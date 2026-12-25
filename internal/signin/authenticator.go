package signin

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/password"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// ErrBadCredentials is returned for a login that does not exist, a password that
// is wrong, and a user who may not sign in. The cases are not told apart.
var ErrBadCredentials = errors.New("invalid credentials")

// maxLogin is the longest login that is looked up: an email address has at most
// 254 characters.
const maxLogin = 320

// ValidPassword reports whether s can be a password: not empty, at most 1024
// bytes and valid UTF-8.
func ValidPassword(s string) bool { return s != "" && len(s) <= maxPassword && utf8.ValidString(s) }

// ValidLogin reports whether s can be an email address or a username that is
// worth looking up.
func ValidLogin(s string) bool { return s != "" && len(s) <= maxLogin && utf8.ValidString(s) }

// Authenticator checks the credentials of a user under the rate limits of
// sign-in. The direct API and the built-in pages both use it, so that they share
// one lockout and give the same answers.
type Authenticator struct {
	pool    *pgxpool.Pool
	limiter *ratelimit.Limiter
	logger  *slog.Logger
	ldap    *LDAPOptions
}

// NewAuthenticator returns an Authenticator.
func NewAuthenticator(pool *pgxpool.Pool, limiter *ratelimit.Limiter, logger *slog.Logger) *Authenticator {
	return &Authenticator{pool: pool, limiter: limiter, logger: logger}
}

// withinBudget counts a check for a login that is no account against the budget
// of the realm and of the instance, and says whether it is within both.
func (a *Authenticator) withinBudget(ctx context.Context, tenant string) (bool, error) {
	for _, c := range []struct {
		purpose ratelimit.Purpose
		tenant  string
	}{{ratelimit.AnonymousSignInAll, directory.SystemTenant}, {ratelimit.AnonymousSignIn, tenant}} {
		_, err := a.limiter.Allow(ctx, c.purpose, c.tenant, ratelimit.Subjects{})
		var limited *ratelimit.LimitedError
		if errors.As(err, &limited) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
	return true, nil
}

// Reject answers a sign-in to a realm that does not exist as a sign-in with a
// wrong password: the attempt counts against the limits of ip, and a hash is
// computed, so that neither the answer nor its time tells an unknown realm from
// a known one. It returns a *ratelimit.LimitedError if ip is over its limit and
// ErrBadCredentials otherwise.
func (a *Authenticator) Reject(ctx context.Context, secret string, ip netip.Addr) error {
	// The counters are of the system realm, which every installation has. The
	// attempt is not about an account, so only the address counts.
	attempt, err := a.limiter.Begin(ctx, directory.SystemTenant, "", ip)
	if err != nil {
		return err
	}
	if within, err := a.withinBudget(ctx, directory.SystemTenant); err != nil {
		return err
	} else if !within {
		password.Pad(ctx)
		return ErrBadCredentials
	}
	if err := directory.Decoy(password.Anonymous(ctx), secret); err != nil {
		if errors.Is(err, password.ErrBusy) {
			if err := attempt.Cancel(ctx); err != nil {
				a.logger.Error("cannot give the attempt back", "error", err.Error())
			}
			return &ratelimit.LimitedError{RetryAfter: password.RetryAfter, Busy: true}
		}
		return err
	}
	return ErrBadCredentials
}

// Authenticate returns the active user of tenant whose email address or
// username is login, if the password is right. The attempt counts against the
// limits of the account and of ip, which may be invalid if it is not known; then
// only the account counts. It returns a *ratelimit.LimitedError if a limit is
// reached and ErrBadCredentials if the credentials are wrong.
//
// If the tenant has an LDAP server set up (see LDAPOptions) the password is
// checked there for a person without a local password, and for everybody if the
// tenant says so. AuthenticateLocal never asks the server.
func (a *Authenticator) Authenticate(ctx context.Context, tenant, login, secret string, ip netip.Addr) (directory.User, error) {
	return a.authenticate(ctx, tenant, login, secret, ip, true)
}

// AuthenticateLocal is Authenticate for the local password only. A change of
// the password uses it: a password that the directory owns is not changed here.
func (a *Authenticator) AuthenticateLocal(ctx context.Context, tenant, login, secret string, ip netip.Addr) (directory.User, error) {
	return a.authenticate(ctx, tenant, login, secret, ip, false)
}

func (a *Authenticator) authenticate(ctx context.Context, tenant, login, secret string, ip netip.Addr, withLDAP bool) (directory.User, error) {
	attempt, err := a.limiter.Begin(ctx, tenant, login, ip)
	if err != nil {
		return directory.User{}, err
	}
	// The email address and the username of one user share a second limit. A
	// login of no user counts the same way, so that neither the answer nor its
	// time tell them apart. Over this limit the answer is the one of a wrong
	// password: a 429 would tell that two logins belong to one user.
	var byID *ratelimit.Attempt
	admit := func(id string) (bool, error) {
		if id == "" {
			id = "login:" + identity.Normalize(login)
		}
		var err error
		byID, err = a.limiter.Allow(ctx, ratelimit.SignIn, tenant, ratelimit.Subjects{ID: id, Via: ip})
		var limited *ratelimit.LimitedError
		if errors.As(err, &limited) {
			return false, nil
		}
		return err == nil, err
	}
	budget := func(ctx context.Context) (bool, error) { return a.withinBudget(ctx, tenant) }
	user, err := a.check(ctx, tenant, login, secret, admit, budget, withLDAP)
	if errors.Is(err, directory.ErrBadLogin) {
		return directory.User{}, ErrBadCredentials
	}
	if errors.Is(err, password.ErrBusy) {
		// No hash was made, so the attempt is not the caller's to pay for.
		for _, counted := range []*ratelimit.Attempt{attempt, byID} {
			if counted == nil {
				continue
			}
			if err := counted.Cancel(ctx); err != nil {
				a.logger.Error("cannot give the attempts back", "tenant", logsafe.Clean(tenant), "error", err.Error())
			}
		}
		return directory.User{}, &ratelimit.LimitedError{RetryAfter: password.RetryAfter, Busy: true}
	}
	if err != nil {
		return directory.User{}, err
	}
	for _, counted := range []*ratelimit.Attempt{attempt, byID} {
		if err := counted.Succeeded(ctx); err != nil {
			a.logger.Error("cannot reset the attempts", "tenant", logsafe.Clean(tenant), "error", err.Error())
		}
	}
	// From now on this source may sign in to the account while the account is
	// locked for guesses from all sources together.
	if err := a.limiter.MarkKnown(ctx, ratelimit.SignIn, tenant, ip, login, user.Subject()); err != nil {
		a.logger.Error("cannot remember the source of the sign-in", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
	return user, nil
}
