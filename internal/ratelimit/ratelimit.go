// Package ratelimit limits attempts such as sign-ins and requests for emails,
// per account, email address, IP address and tenant, with limits per purpose.
// The counters are in PostgreSQL, so all replicas share them.
package ratelimit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/identity"
)

// Rule is the limit of one counter.
type Rule struct {
	// Max is how many attempts are allowed in a window. Zero means that the
	// counter is not used.
	Max int
	// Window is how long attempts are counted together.
	Window time.Duration
	// Lockout is how long the counter refuses attempts after it went over.
	Lockout time.Duration
}

// Purpose is a kind of attempt with its own limits. Its counters are separate
// from those of every other purpose, so a flood of reset requests cannot lock
// anybody out of signing in.
type Purpose struct {
	// Name goes into the key of every counter, so it must be unique.
	Name string
	// User counts per account, the login or the id of the user.
	User Rule
	// Address counts per email address that a message would go to.
	Address Rule
	// Source counts per IP address of the end user.
	Source Rule
	// Pair makes User count per account and source apart, with the rule of
	// User, besides a counter of the account alone that allows
	// AccountFactor times as many attempts and does not stop a source that has
	// signed in to the account before. A caller who guesses is stopped by the
	// counter of its source as early as before, while guesses from many
	// sources cannot lock the real user out of the place they sign in from.
	Pair bool
	// Tenant counts all attempts of the purpose in a tenant. It bounds what a
	// tenant can send, at the price that an attacker who reaches it can refuse
	// the flow for everybody in the tenant.
	Tenant Rule
}

// maxWindow is the longest window a rule may have.
const maxWindow = 24 * time.Hour

var (
	// SignIn limits sign-in and change-password: an account allows 5 attempts in
	// 15 minutes, and an IP address more, because many users can share one.
	SignIn = Purpose{
		Name:   "sign_in",
		User:   Rule{Max: 5, Window: 15 * time.Minute, Lockout: 15 * time.Minute},
		Source: Rule{Max: 20, Window: 15 * time.Minute, Lockout: 15 * time.Minute},
		Pair:   true,
	}
	// TOTP limits the codes of the second factor, per user. It is its own
	// purpose, so that neither a right password nor a password reset starts it
	// over. It locks longer than sign-in, because a code has only six digits.
	TOTP = Purpose{
		Name: "totp",
		User: Rule{Max: 5, Window: time.Hour, Lockout: time.Hour},
	}
	// TOTPWarning counts the wrong codes of the second factor, per user. It
	// refuses nothing that is asked for: the third wrong code of an hour is the
	// one that tells the user, and no other one does so for a day.
	TOTPWarning = Purpose{
		Name: "totp_warning",
		User: Rule{Max: 2, Window: time.Hour, Lockout: 24 * time.Hour},
	}
	// SMTPTest limits the test messages of the management API: per caller, per
	// recipient and per tenant. Each one makes a connection and may send mail.
	SMTPTest = Purpose{
		Name:    "smtp_test",
		User:    Rule{Max: 5, Window: 15 * time.Minute, Lockout: 15 * time.Minute},
		Address: Rule{Max: 3, Window: time.Hour, Lockout: time.Hour},
		Tenant:  Rule{Max: 20, Window: time.Hour, Lockout: 10 * time.Minute},
	}
	// IDPTest limits the discovery tests of the management API: per caller and
	// per tenant. Each one makes requests to a server that an administrator
	// named.
	IDPTest = Purpose{
		Name:   "idp_test",
		User:   Rule{Max: 20, Window: 15 * time.Minute, Lockout: 15 * time.Minute},
		Tenant: Rule{Max: 60, Window: time.Hour, Lockout: 10 * time.Minute},
	}
	// AuthorizationFailure limits how many failed requests to the authorization
	// endpoint are written to the audit log. A request that fails is still
	// answered; only the event is dropped once an address is over the limit, so
	// that nobody can fill the log with bad requests.
	AuthorizationFailure = Purpose{
		Name:   "authorization_failure",
		Source: Rule{Max: 30, Window: 5 * time.Minute, Lockout: 5 * time.Minute},
	}
	// LoginChallenge limits how many sign-ins at a custom login page an IP
	// address can start. Each one stores a challenge and an audit event.
	LoginChallenge = Purpose{
		Name:   "login_challenge",
		Source: Rule{Max: 100, Window: 5 * time.Minute, Lockout: time.Minute},
	}
	// PersonalTokenFailure limits the requests with a personal access token
	// that does not work: per IP address, and per token id, which is only known
	// to somebody who has seen it. A request with a token that works is not
	// counted. Beyond the limit the answer is 429, and no event is written.
	PersonalTokenFailure = Purpose{
		Name:   "personal_token_failure",
		User:   Rule{Max: 10, Window: 15 * time.Minute, Lockout: 15 * time.Minute},
		Source: Rule{Max: 30, Window: 5 * time.Minute, Lockout: 5 * time.Minute},
	}
	// PersonalTokenCreate limits how many tokens a user can make: they are
	// made on the account page or by the API, which both need a sign-in, but a
	// stolen session should not fill the table.
	PersonalTokenCreate = Purpose{
		Name: "personal_token_create",
		User: Rule{Max: 10, Window: time.Hour, Lockout: time.Hour},
	}
	// AnonymousSignIn is a budget of the work for logins that are no account, for
	// each realm: the decoy hashes of sign-ins with an unknown login, or with an
	// account that is locked. It is checked before the hash. Beyond it the
	// answer is the one of a wrong password, after a pause and without a hash.
	// Ordinary use stays far below it, as it counts only the attempts that
	// cannot work.
	AnonymousSignIn = Purpose{
		Name:   "anonymous_sign_in",
		Tenant: Rule{Max: 600, Window: time.Minute, Lockout: time.Minute},
	}
	// AnonymousSignInAll is the same budget for the whole instance, counted in
	// the system realm: the sum over the realms, so that many realms do not
	// multiply it.
	AnonymousSignInAll = Purpose{
		Name:   "anonymous_sign_in_all",
		Tenant: Rule{Max: 3000, Window: time.Minute, Lockout: time.Minute},
	}
	// AnonymousFailure limits how many failures of callers that are not known
	// are written to the audit log: per address, and per realm for all
	// addresses together. A failure that is not written is still answered
	// and counted by the limits of the sign-in; only its event is dropped, so
	// that nobody can fill the log with failures.
	AnonymousFailure = Purpose{
		Name:   "anonymous_failure",
		Source: Rule{Max: 10, Window: 5 * time.Minute, Lockout: 5 * time.Minute},
		Tenant: Rule{Max: 60, Window: 5 * time.Minute, Lockout: 5 * time.Minute},
	}
	// AnonymousSummary limits the events that say that failures were left out:
	// a few for each realm in a window, whatever the number of addresses.
	AnonymousSummary = Purpose{
		Name:   "anonymous_summary",
		Tenant: Rule{Max: 12, Window: 5 * time.Minute, Lockout: 5 * time.Minute},
	}
	// PanelChallenge limits the lookups of a second-factor challenge of the admin
	// panel, per IP address. A right challenge gives its attempt back, so that
	// only guesses count.
	PanelChallenge = Purpose{
		Name:   "panel_challenge",
		Source: Rule{Max: 30, Window: 5 * time.Minute, Lockout: 5 * time.Minute},
	}
	// LoginRequest limits the sign-in requests that the authorization endpoint
	// stores for the sign-in page, per IP address and per tenant. A request
	// lives 15 minutes, so the tenant counter, which has the same window, is
	// the most requests that wait in the table of one tenant: about 20 MB.
	LoginRequest = Purpose{
		Name:   "login_request",
		Source: Rule{Max: 120, Window: 5 * time.Minute, Lockout: time.Minute},
		Tenant: Rule{Max: 50000, Window: 15 * time.Minute, Lockout: time.Minute},
	}
	// SocialStart limits the starts of a sign-in with Google or Apple, per IP
	// address and per tenant. A start is a row for 10 minutes, so the tenant
	// counter is the most that wait in the table of one tenant.
	SocialStart = Purpose{
		Name:   "social_start",
		Source: Rule{Max: 120, Window: 5 * time.Minute, Lockout: time.Minute},
		Tenant: Rule{Max: 20000, Window: 10 * time.Minute, Lockout: time.Minute},
	}
	// SocialCallback limits the answers of a provider, per IP address. Each one
	// costs a request to the provider.
	SocialCallback = Purpose{
		Name:   "social_callback",
		Source: Rule{Max: 120, Window: 5 * time.Minute, Lockout: time.Minute},
	}
	// SocialContinue limits the last step of the sign-in, per IP address.
	SocialContinue = Purpose{
		Name:   "social_continue",
		Source: Rule{Max: 120, Window: 5 * time.Minute, Lockout: time.Minute},
	}
	// SAMLSSO limits the requests of applications that sign in with SAML to
	// Tugra (its metadata and its single sign-on service), per IP address.
	SAMLSSO = Purpose{
		Name:   "saml_sso",
		Source: Rule{Max: 120, Window: 5 * time.Minute, Lockout: time.Minute},
	}
	// SocialNative limits the native sign-ins with an ID token, per client of
	// the backend and, when the backend names it, per IP address of the end
	// user. Each one may fetch the keys of the provider and writes rows.
	SocialNative = Purpose{
		Name:   "social_native",
		User:   Rule{Max: 1200, Window: 5 * time.Minute, Lockout: time.Minute},
		Source: Rule{Max: 60, Window: 5 * time.Minute, Lockout: time.Minute},
	}
	// SocialNonce limits the nonces that a backend asks for: per client and
	// per tenant. A nonce is a row for 5 minutes, so the tenant counter is the
	// most that wait in the table of one tenant.
	SocialNonce = Purpose{
		Name:   "social_nonce",
		User:   Rule{Max: 1200, Window: 5 * time.Minute, Lockout: time.Minute},
		Source: Rule{Max: 120, Window: 5 * time.Minute, Lockout: time.Minute},
		Tenant: Rule{Max: 20000, Window: 5 * time.Minute, Lockout: time.Minute},
	}
	// PasskeyStart limits the ceremonies of a sign-in with a passkey that a
	// client or a browser starts: per client of the backend, per IP address and
	// per tenant. A ceremony is a row for 5 minutes, so the tenant counter is the
	// most that wait in the table of one tenant.
	PasskeyStart = Purpose{
		Name:   "passkey_start",
		User:   Rule{Max: 1200, Window: 5 * time.Minute, Lockout: time.Minute},
		Source: Rule{Max: 120, Window: 5 * time.Minute, Lockout: time.Minute},
		Tenant: Rule{Max: 20000, Window: 5 * time.Minute, Lockout: time.Minute},
	}
	// PasskeyFinish limits the answers of authenticators, per client and per IP
	// address. Each one checks a signature.
	PasskeyFinish = Purpose{
		Name:   "passkey_finish",
		User:   Rule{Max: 1200, Window: 5 * time.Minute, Lockout: time.Minute},
		Source: Rule{Max: 60, Window: 5 * time.Minute, Lockout: time.Minute},
	}
	// SocialNotification limits the server-to-server notifications of a
	// provider, per IP address and per tenant. Each one may fetch the keys of the
	// provider and writes rows. Apple sends from a few addresses, and retries.
	SocialNotification = Purpose{
		Name:   "social_notification",
		Source: Rule{Max: 600, Window: 5 * time.Minute, Lockout: time.Minute},
		Tenant: Rule{Max: 3000, Window: 5 * time.Minute, Lockout: time.Minute},
	}
	// TokenClient limits the authentication of confidential clients at the token
	// endpoint, per client and per IP address. A client allows many attempts,
	// because it is used by many users and a lockout stops all of them, and a
	// short lockout. The secret is long and random, so guessing it is no
	// realistic danger, and the limit mainly bounds the load. Only wrong secrets
	// count (see Check).
	TokenClient = Purpose{
		Name:   "token_client",
		User:   Rule{Max: 100, Window: 5 * time.Minute, Lockout: time.Minute},
		Source: Rule{Max: 30, Window: 5 * time.Minute, Lockout: 5 * time.Minute},
	}
	// TokenCode limits the exchange of authorization codes, per client and per IP
	// address. Only codes that do not work count (see Check).
	TokenCode = Purpose{
		Name:   "token_code",
		User:   Rule{Max: 300, Window: 5 * time.Minute, Lockout: time.Minute},
		Source: Rule{Max: 30, Window: 5 * time.Minute, Lockout: 5 * time.Minute},
	}
	// TokenRevoke limits requests to the revocation endpoint, per client and per
	// IP address. Every request counts, also for public clients, which are not
	// authenticated.
	TokenRevoke = Purpose{
		Name:   "token_revoke",
		User:   Rule{Max: 300, Window: 5 * time.Minute, Lockout: time.Minute},
		Source: Rule{Max: 60, Window: 5 * time.Minute, Lockout: 5 * time.Minute},
	}
	// PasswordReset limits requests for a reset email. It is slower than sign-in,
	// because every request sends an email.
	PasswordReset = Purpose{
		Name:    "password_reset",
		Address: Rule{Max: 3, Window: time.Hour, Lockout: time.Hour},
		Source:  Rule{Max: 10, Window: time.Hour, Lockout: time.Hour},
		Tenant:  Rule{Max: 300, Window: time.Hour, Lockout: 10 * time.Minute},
	}
	// Invitation limits invitations and resends. Every one sends an email.
	Invitation = Purpose{
		Name:    "invitation",
		Address: Rule{Max: 3, Window: time.Hour, Lockout: time.Hour},
		Tenant:  Rule{Max: 300, Window: time.Hour, Lockout: 10 * time.Minute},
	}
	// EnrolmentCode limits the emails with a code for the first second factor,
	// per user and per address. Every request sends an email, and a new code
	// replaces the old one, so a flood could keep a user from using a code.
	EnrolmentCode = Purpose{
		Name:    "enrolment_code",
		User:    Rule{Max: 3, Window: time.Hour, Lockout: time.Hour},
		Address: Rule{Max: 3, Window: time.Hour, Lockout: time.Hour},
		Tenant:  Rule{Max: 300, Window: time.Hour, Lockout: 10 * time.Minute},
	}
	// EnrolmentProof limits the codes that are tried for the first second
	// factor, per user, whatever the code. A code allows five tries itself; this
	// bounds what is asked, and written to the audit log, when there is no code.
	EnrolmentProof = Purpose{
		Name: "enrolment_proof",
		User: Rule{Max: 20, Window: time.Hour, Lockout: time.Hour},
	}
	// SMSTest limits the test messages to the SMS webhook of the management
	// API: per caller, per number and per tenant. Each one costs a text message.
	SMSTest = Purpose{
		Name:    "sms_test",
		User:    Rule{Max: 5, Window: 15 * time.Minute, Lockout: 15 * time.Minute},
		Address: Rule{Max: 3, Window: time.Hour, Lockout: time.Hour},
		Tenant:  Rule{Max: 20, Window: time.Hour, Lockout: 10 * time.Minute},
	}
	// PhoneCode limits the codes that are sent to a phone number, per user, per
	// number, per IP address and per tenant, by the hour. Every code is a text
	// message that costs money, and a flood is also a way to harass a number.
	PhoneCode = Purpose{
		Name:    "phone_code",
		User:    Rule{Max: 3, Window: time.Hour, Lockout: time.Hour},
		Address: Rule{Max: 3, Window: time.Hour, Lockout: time.Hour},
		Source:  Rule{Max: 10, Window: time.Hour, Lockout: time.Hour},
		Tenant:  Rule{Max: 300, Window: time.Hour, Lockout: 10 * time.Minute},
	}
	// PhoneCodeDaily is the cap of a day for the same counters, so that the
	// hourly rules cannot be spread out to pump traffic to premium numbers:
	// per user, per number, per IP address and per tenant.
	PhoneCodeDaily = Purpose{
		Name:    "phone_code_daily",
		User:    Rule{Max: 10, Window: 24 * time.Hour, Lockout: time.Hour},
		Address: Rule{Max: 10, Window: 24 * time.Hour, Lockout: time.Hour},
		Source:  Rule{Max: 30, Window: 24 * time.Hour, Lockout: time.Hour},
		Tenant:  Rule{Max: 1000, Window: 24 * time.Hour, Lockout: time.Hour},
	}
	// PhoneProof limits the codes that are tried for a phone number, per user,
	// whatever the code. A code allows five tries itself; this bounds what is
	// asked when there is no code.
	PhoneProof = Purpose{
		Name: "phone_proof",
		User: Rule{Max: 20, Window: time.Hour, Lockout: time.Hour},
	}
	// VerifyPassword limits the tries of the password that the page of a
	// verification link asks for, per user, so that a link cannot be used to
	// guess the password of an account.
	VerifyPassword = Purpose{
		Name: "verify_password",
		User: Rule{Max: 10, Window: 15 * time.Minute, Lockout: 15 * time.Minute},
	}
	// EmailVerification limits requests for a new verification email.
	EmailVerification = Purpose{
		Name:    "email_verification",
		User:    Rule{Max: 3, Window: time.Hour, Lockout: time.Hour},
		Address: Rule{Max: 3, Window: time.Hour, Lockout: time.Hour},
		Source:  Rule{Max: 10, Window: time.Hour, Lockout: time.Hour},
		Tenant:  Rule{Max: 300, Window: time.Hour, Lockout: 10 * time.Minute},
	}
)

// LimitedError reports that a limit is reached.
type LimitedError struct {
	// RetryAfter is when the next attempt can succeed.
	RetryAfter time.Duration
	// Started is true for the one attempt that put the counter over its limit.
	// Every later attempt of the lockout has it false, so a caller can audit the
	// start of a lockout once and not each refusal.
	Started bool
	// Counter says which counter refused: "ip", "ip48", "account", "id",
	// "address" or "tenant".
	Counter string
	// Busy says that nothing counted against the caller: the server had no
	// capacity to check the attempt, and the caller should try again later.
	Busy bool
}

func (e *LimitedError) Error() string {
	return fmt.Sprintf("too many attempts, retry in %s", e.RetryAfter)
}

// Seconds is RetryAfter in whole seconds, rounded up and at least 1, for the
// Retry-After header.
func (e *LimitedError) Seconds() int {
	return max(1, int((e.RetryAfter+time.Second-1)/time.Second))
}

// Limiter counts attempts.
type Limiter struct {
	pool   *pgxpool.Pool
	secret []byte

	// gates holds the checks of this process that are running, by the key of
	// their counter (see Check).
	mu    sync.Mutex
	gates map[string]*gate
}

// New returns a Limiter that keeps its counters in pool. The keys of the
// counters are HMACs under secret, so the table cannot be reversed to logins or
// addresses without it.
func New(pool *pgxpool.Pool, secret []byte) *Limiter {
	return &Limiter{pool: pool, secret: secret, gates: map[string]*gate{}}
}

// Subjects say what an attempt is about. A counter is used only if its rule is
// set in the purpose and its subject is known.
type Subjects struct {
	User string
	// ID counts under the rule of User, apart from the logins: it is what a
	// login stands for, so that all logins of one user share a limit.
	ID      string
	Address string
	// Source may be invalid if it is not known.
	Source netip.Addr
	// Via is the source for the counters per account and source of a purpose
	// with Pair, when Source is not counted by this attempt, because another
	// call of the same sign-in counts it.
	Via netip.Addr
}

// counter is one counter of an attempt.
type counter struct {
	kind string
	key  []byte
	rule Rule
	// clear says that a success clears the counter, and otherwise gives its
	// attempt back.
	clear bool
}

// Attempt is one counted attempt that was allowed.
type Attempt struct {
	limiter  *Limiter
	tenant   string
	counters []counter
}

// Begin counts an attempt to sign in as login in tenant from ip, which may be
// invalid if it is not known. It returns a *LimitedError if the account or the
// address is over its limit.
func (l *Limiter) Begin(ctx context.Context, tenant, login string, ip netip.Addr) (*Attempt, error) {
	return l.Allow(ctx, SignIn, tenant, Subjects{User: login, Source: ip})
}

// Allow counts an attempt of purpose in tenant. It returns a *LimitedError if
// any of the counters is over its limit. The attempt is counted before it is
// checked, so attempts made at the same moment cannot all pass. A refused
// attempt counts only against the IP address and the counter that refused it,
// so that a caller over one limit cannot fill the others.
func (l *Limiter) Allow(ctx context.Context, purpose Purpose, tenant string, subjects Subjects) (*Attempt, error) {
	a := &Attempt{limiter: l, tenant: tenant}
	via := subjects.Source
	if subjects.Via.IsValid() {
		via = subjects.Via
	}
	pair := purpose.Pair && via.IsValid()
	accountRule := purpose.User
	var known map[string]bool
	if pair {
		accountRule = accountLimit(purpose.User)
		var err error
		if known, err = l.knownSources(ctx, tenant, purpose, via, subjects.User, subjects.ID); err != nil {
			return nil, err
		}
	}
	var err error
	if a.counters, err = l.counters(purpose, subjects, via, pair, accountRule, known); err != nil {
		return nil, err
	}
	var retry int32
	var started bool
	var refusedBy string
	err = pgx.BeginFunc(ctx, l.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		for i, c := range a.counters {
			row, err := q.RegisterAttempt(ctx, dbgen.RegisterAttemptParams{
				TenantID: tenant, Key: c.key, WindowSeconds: c.rule.Window.Seconds(), MaxAttempts: int32(c.rule.Max), LockoutSeconds: c.rule.Lockout.Seconds(),
			})
			if err != nil {
				return err
			}
			if row.RetrySeconds == 0 {
				continue
			}
			// Give back what the counters before this one took.
			retry, started, refusedBy = row.RetrySeconds, row.LockStarted, c.kind
			for _, taken := range a.counters[:i] {
				if !taken.clear {
					continue
				}
				if err := q.RefundAttempt(ctx, dbgen.RefundAttemptParams{TenantID: tenant, Key: taken.key}); err != nil {
					return err
				}
			}
			return nil
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if retry > 0 {
		return nil, &LimitedError{RetryAfter: time.Duration(retry) * time.Second, Started: started, Counter: refusedBy}
	}
	return a, nil
}

// counters lists the counters of an attempt that are used.
func (l *Limiter) counters(purpose Purpose, subjects Subjects, via netip.Addr, pair bool, accountRule Rule, known map[string]bool) ([]counter, error) {
	var counters []counter
	// The IP address first, so that a caller over its limit reaches no other
	// counter. One order everywhere, so that concurrent attempts cannot
	// deadlock.
	for _, c := range []struct {
		kind, value string
		rule        Rule
		known       bool
		clear       bool
	}{
		{"ip", prefix(subjects.Source), purpose.Source, subjects.Source.IsValid(), false},
		{"ip48", prefix48(subjects.Source), aggregate(purpose.Source), is6(subjects.Source), false},
		{"pair", pairValue(subjects.User, via), purpose.User, pair && subjects.User != "", true},
		{"account", identity.Normalize(subjects.User), accountRule, subjects.User != "" && !knownSource(known, l.key(purpose.Name, "known", pairValue(subjects.User, via))), true},
		{"pairid", pairValue(subjects.ID, via), purpose.User, pair && subjects.ID != "", true},
		{"id", subjects.ID, accountRule, subjects.ID != "" && !knownSource(known, l.key(purpose.Name, "known", pairValue(subjects.ID, via))), true},
		{"address", identity.Normalize(subjects.Address), purpose.Address, subjects.Address != "", true},
		{"tenant", "", purpose.Tenant, true, false},
	} {
		if c.rule.Max <= 0 || !c.known {
			continue
		}
		if c.rule.Window <= 0 || c.rule.Window > maxWindow || c.rule.Lockout <= 0 {
			return nil, fmt.Errorf("ratelimit: the %s rule of %q is not valid", c.kind, purpose.Name)
		}
		counters = append(counters, counter{kind: c.kind, key: l.key(purpose.Name, c.kind, c.value), rule: c.rule, clear: c.clear})
	}
	return counters, nil
}

// Cancel gives every counter its attempt back, for an attempt that was not
// checked after all, because the server was too busy. The account and the
// address are not to blame, and must not come nearer to their limit.
func (a *Attempt) Cancel(ctx context.Context) error {
	return pgx.BeginFunc(ctx, a.limiter.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		for _, c := range a.counters {
			if err := q.RefundAttempt(ctx, dbgen.RefundAttemptParams{TenantID: a.tenant, Key: c.key}); err != nil {
				return err
			}
		}
		return nil
	})
}

// Succeeded tells that the attempt used the right password, or its token. The
// counters of the account and of the address start over, and the counters of
// the IP address and of the tenant get their attempt back, so that many users
// behind one address do not use up its limit.
func (a *Attempt) Succeeded(ctx context.Context) error {
	return pgx.BeginFunc(ctx, a.limiter.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		for _, c := range a.counters {
			if c.clear {
				if err := q.ClearAttempts(ctx, dbgen.ClearAttemptsParams{TenantID: a.tenant, Key: c.key}); err != nil {
					return err
				}
			} else if err := q.RefundAttempt(ctx, dbgen.RefundAttemptParams{TenantID: a.tenant, Key: c.key}); err != nil {
				return err
			}
		}
		return nil
	})
}

type sourceKey struct{}

// WithSource tells ClearUser which source the caller is, so that it can forget
// the counters of the account and that source too.
func WithSource(ctx context.Context, ip netip.Addr) context.Context {
	return context.WithValue(ctx, sourceKey{}, ip)
}

// ClearUser forgets the attempts of a user, and with them a lockout, for
// example after a password reset: those counted by each of the logins and by
// the id, and for a purpose with Pair those of the account and from. Empty
// logins are skipped. Counters of IP addresses stay.
func (l *Limiter) ClearUser(ctx context.Context, purpose Purpose, tenant, id string, logins ...string) error {
	from, _ := ctx.Value(sourceKey{}).(netip.Addr)
	keys := [][]byte{l.key(purpose.Name, "id", id)}
	if purpose.Pair && from.IsValid() {
		keys = append(keys, l.key(purpose.Name, "pairid", pairValue(id, from)))
	}
	for _, login := range logins {
		if login != "" {
			keys = append(keys, l.key(purpose.Name, "account", identity.Normalize(login)))
			if purpose.Pair && from.IsValid() {
				keys = append(keys, l.key(purpose.Name, "pair", pairValue(login, from)))
			}
		}
	}
	var failed []error
	for _, key := range keys {
		failed = append(failed, dbgen.New(l.pool).ClearAttempts(ctx, dbgen.ClearAttemptsParams{TenantID: tenant, Key: key}))
	}
	return errors.Join(failed...)
}

// Purge deletes counters that no longer count.
func Purge(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := dbgen.New(pool).PurgeRateLimits(ctx)
	return err
}

// prefix returns the address as it is counted: an IPv6 address stands for its
// /64, which one subscriber controls.
func prefix(ip netip.Addr) string {
	ip = ip.Unmap().WithZone("")
	if ip.Is4() {
		return ip.String()
	}
	return netip.PrefixFrom(ip, 64).Masked().String()
}

// AggregateFactor is how many times the limit of an IPv6 /64 the whole /48 of
// it may use. One subscriber has a /64, a site has a /48, and an attacker who is
// given a /48 has 65,536 of them, so the /64 counters alone would not limit
// them.
const AggregateFactor = 10

// AccountFactor is how many times the limit of an account and one source the
// account may take from all sources together, for a purpose with Pair.
const AccountFactor = 10

// accountLimit is the rule of an account over all sources.
func accountLimit(r Rule) Rule {
	if r.Max > 0 {
		r.Max *= AccountFactor
	}
	return r
}

// knownAfter is how long a source that signed in to an account is known.
const knownAfter = 30 * 24 * time.Hour

func pairValue(subject string, via netip.Addr) string {
	if subject == "" || !via.IsValid() {
		return ""
	}
	return identity.Normalize(subject) + "|" + prefix(via)
}

func knownSource(known map[string]bool, key []byte) bool { return known[string(key)] }

// knownSources tells which of the accounts the source has signed in to in the
// last 30 days. The marker is written only after a right password.
func (l *Limiter) knownSources(ctx context.Context, tenant string, purpose Purpose, via netip.Addr, subjects ...string) (map[string]bool, error) {
	var keys [][]byte
	for _, subject := range subjects {
		if subject != "" {
			keys = append(keys, l.key(purpose.Name, "known", pairValue(subject, via)))
		}
	}
	found := map[string]bool{}
	if len(keys) == 0 {
		return found, nil
	}
	rows, err := dbgen.New(l.pool).KnownSources(ctx, dbgen.KnownSourcesParams{TenantID: tenant, Keys: keys})
	if err != nil {
		return nil, err
	}
	for _, k := range rows {
		found[string(k)] = true
	}
	return found, nil
}

// MarkKnown remembers that via signed in to the accounts, which may be logins
// and ids, so that the lockout of the account over all sources does not stop
// it. A failure is returned for the caller to log: the sign-in worked.
func (l *Limiter) MarkKnown(ctx context.Context, purpose Purpose, tenant string, via netip.Addr, subjects ...string) error {
	if !purpose.Pair || !via.IsValid() {
		return nil
	}
	var failed []error
	for _, subject := range subjects {
		if subject == "" {
			continue
		}
		failed = append(failed, dbgen.New(l.pool).MarkKnownSource(ctx, dbgen.MarkKnownSourceParams{
			TenantID: tenant, Key: l.key(purpose.Name, "known", pairValue(subject, via)), WindowSeconds: int32(knownAfter.Seconds()),
		}))
	}
	return errors.Join(failed...)
}

// aggregate is the rule of a /48: that of a /64, AggregateFactor times as many
// attempts.
func aggregate(r Rule) Rule {
	if r.Max > 0 {
		r.Max *= AggregateFactor
	}
	return r
}

func is6(ip netip.Addr) bool { return ip.IsValid() && !ip.Unmap().Is4() }

// prefix48 is the /48 of an IPv6 address, and empty for others.
func prefix48(ip netip.Addr) string {
	if !is6(ip) {
		return ""
	}
	return netip.PrefixFrom(ip.Unmap().WithZone(""), 48).Masked().String()
}

// key maps what is counted to a keyed hash, so that the table holds no personal
// data and no unsalted hash of it.
func (l *Limiter) key(purpose, kind, value string) []byte {
	mac := hmac.New(sha256.New, l.secret)
	mac.Write([]byte(purpose + "\x00" + kind + "\x00" + value))
	return mac.Sum(nil)
}
