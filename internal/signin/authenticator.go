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
}

// NewAuthenticator returns an Authenticator.
func NewAuthenticator(pool *pgxpool.Pool, limiter *ratelimit.Limiter, logger *slog.Logger) *Authenticator {
	return &Authenticator{pool: pool, limiter: limiter, logger: logger}
}

// Reject answers a sign-in to a realm that does not exist as a sign-in with a
// wrong password: the attempt counts against the limits of ip, and a hash is
// computed, so that neither the answer nor its time tells an unknown realm from
// a known one. It returns a *ratelimit.LimitedError if ip is over its limit and
// ErrBadCredentials otherwise.
func (a *Authenticator) Reject(ctx context.Context, secret string, ip netip.Addr) error {
	// The counters are of the system realm, which every installation has. The
	// attempt is not about an account, so only the address counts.
	if _, err := a.limiter.Begin(ctx, directory.SystemTenant, "", ip); err != nil {
		return err
	}
	if err := directory.Decoy(ctx, secret); err != nil {
		return err
	}
	return ErrBadCredentials
}

// Authenticate returns the active user of tenant whose email address or
// username is login, if the password is right. The attempt counts against the
// limits of the account and of ip, which may be invalid if it is not known; then
// only the account counts. It returns a *ratelimit.LimitedError if a limit is
// reached and ErrBadCredentials if the credentials are wrong.
func (a *Authenticator) Authenticate(ctx context.Context, tenant, login, secret string, ip netip.Addr) (directory.User, error) {
	attempt, err := a.limiter.Begin(ctx, tenant, login, ip)
	if err != nil {
		return directory.User{}, err
	}
	// The email address and the username of one user share a second limit. A
	// login of no user counts the same way, so that neither the answer nor its
	// time tell them apart. Over this limit the answer is the one of a wrong
	// password: a 429 would tell that two logins belong to one user.
	var byID *ratelimit.Attempt
	user, err := directory.AuthenticateUser(ctx, a.pool, tenant, login, secret, func(id string) (bool, error) {
		if id == "" {
			id = "login:" + identity.Normalize(login)
		}
		var err error
		byID, err = a.limiter.Allow(ctx, ratelimit.SignIn, tenant, ratelimit.Subjects{ID: id})
		var limited *ratelimit.LimitedError
		if errors.As(err, &limited) {
			return false, nil
		}
		return err == nil, err
	})
	if errors.Is(err, directory.ErrBadLogin) {
		return directory.User{}, ErrBadCredentials
	}
	if err != nil {
		return directory.User{}, err
	}
	for _, counted := range []*ratelimit.Attempt{attempt, byID} {
		if err := counted.Succeeded(ctx); err != nil {
			a.logger.Error("cannot reset the attempts", "tenant", logsafe.Clean(tenant), "error", err.Error())
		}
	}
	return user, nil
}
