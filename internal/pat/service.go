package pat

import (
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// ErrInvalid reports a token that is not accepted, whatever the reason: the
// caller learns nothing more.
var ErrInvalid = errors.New("the personal access token is not valid")

// Results of an authentication, as the metric and the audit event name them.
const (
	ResultSuccess     = "success"
	ResultInvalid     = "invalid"      // malformed, unknown, wrong secret or another tenant
	ResultExpired     = "expired"      // the token has expired
	ResultDisabled    = "disabled"     // the tenant turned tokens off, or the user is not active
	ResultRateLimited = "rate_limited" // too many failures from the address or for the token
)

// Options are what the service needs. Limiter, Audit and ClientIP may be nil in
// tests that do not use them; Observe may always be nil.
type Options struct {
	Pool     *pgxpool.Pool
	Limiter  *ratelimit.Limiter
	Audit    *audit.Recorder
	ClientIP *clientip.Resolver
	// Observe is told the result of every authentication.
	Observe func(result string)
	Logger  *slog.Logger
	// Now is the clock; time.Now if nil.
	Now func() time.Time
}

// Service authenticates personal access tokens.
type Service struct{ o Options }

// NewService returns the service.
func NewService(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Service{o: o}
}

// Token is an authenticated token.
type Token struct {
	ID     string
	Tenant string
	UserID pgtype.UUID
	// Scopes are those of the token. What it may do is the part of them that
	// the user holds now, see directory.PersonalTokenAccess.
	Scopes []string
}

// Authenticate checks the bearer token of a request. realm is the tenant that
// the request is about, or "" to accept the tenant of the token itself; a token
// of another tenant, and every token if realm is the system realm, is invalid.
// The token must be well-formed, known, with the right secret (compared in
// constant time), not expired, its tenant must have tokens turned on and its
// user be active. It returns ErrInvalid, a *ratelimit.LimitedError for a
// caller that has failed too often, or another error for a failure that is not
// the caller's. The first use of a token is audited, and so is each failure
// that names a known token.
func (s *Service) Authenticate(ctx context.Context, realm string, r *http.Request, bearer string) (Token, error) {
	ip := netip.Addr{}
	if s.o.ClientIP != nil && r != nil {
		ip = s.o.ClientIP.Addr(r)
	}
	id, secret, ok := Parse(bearer)
	if !ok {
		return Token{}, s.fail(ctx, ip, "", nil, ResultInvalid)
	}
	hash := Hash(secret)
	found, err := directory.LookupPersonalToken(ctx, s.o.Pool, id)
	if errors.Is(err, directory.ErrNotFound) {
		// The same work as for a wrong secret, so that the time tells nothing.
		subtle.ConstantTimeCompare(hash, make([]byte, len(hash)))
		return Token{}, s.fail(ctx, ip, id, nil, ResultInvalid)
	}
	if err != nil {
		return Token{}, err
	}
	switch {
	case subtle.ConstantTimeCompare(hash, found.SecretHash) != 1,
		realm != "" && found.Tenant != realm,
		found.Tenant == directory.SystemTenant:
		return Token{}, s.fail(ctx, ip, id, &found, ResultInvalid)
	case found.Expired(s.o.Now()):
		return Token{}, s.fail(ctx, ip, id, &found, ResultExpired)
	case !found.Enabled, !found.IsActive():
		return Token{}, s.fail(ctx, ip, id, &found, ResultDisabled)
	}
	s.touch(ctx, found, ip)
	s.observe(ResultSuccess)
	return Token{ID: found.ID, Tenant: found.Tenant, UserID: found.UserID, Scopes: found.Scopes}, nil
}

// touch records the use. A failure to write must not refuse a token that is
// right, so it is only logged.
func (s *Service) touch(ctx context.Context, t directory.PersonalTokenLookup, ip netip.Addr) {
	first, _, err := directory.TouchPersonalToken(ctx, s.o.Pool, t.Tenant, t.ID, ip)
	if err != nil {
		s.o.Logger.Error("cannot record the use of a personal access token", "tenant", logsafe.Clean(t.Tenant), "error", err.Error())
		return
	}
	if first && s.o.Audit != nil {
		s.o.Audit.Record(ctx, audit.Event{
			Tenant: t.Tenant, Action: "pat.use", Outcome: audit.Success,
			Actor:  audit.Actor{Type: audit.User, ID: directory.UUIDString(t.UserID), Realm: t.Tenant},
			Target: audit.Target{Type: "token", ID: t.ID}, Details: map[string]any{"first": true},
		})
	}
}

func (s *Service) observe(result string) {
	if s.o.Observe != nil {
		s.o.Observe(result)
	}
}

// fail counts a failure against the address and the token, and answers. Beyond
// the limit it returns the limit error and writes nothing; otherwise it writes
// an event if the token is a known one, which is the only case that names a user.
//
// The id that came from the request only keys the counters. The audit event
// names the token by what the database returned (known), never by the text of
// the Authorization header, so that no part of the header reaches the log.
func (s *Service) fail(ctx context.Context, ip netip.Addr, id string, known *directory.PersonalTokenLookup, result string) error {
	tenant := ""
	if known != nil {
		tenant = known.Tenant
	}
	if s.o.Limiter != nil {
		// A token that no tenant has is counted with the system realm, as the
		// counters have a tenant.
		bucket := cmp.Or(tenant, directory.SystemTenant)
		_, err := s.o.Limiter.Allow(ctx, ratelimit.PersonalTokenFailure, bucket, ratelimit.Subjects{ID: id, Source: ip})
		var limited *ratelimit.LimitedError
		switch {
		case errors.As(err, &limited):
			s.observe(ResultRateLimited)
			return err
		case err != nil:
			return err
		}
	}
	s.observe(result)
	if known != nil && s.o.Audit != nil {
		s.o.Audit.Record(ctx, audit.Event{
			Tenant: known.Tenant, Action: "pat.use", Outcome: audit.Failure,
			Actor:  audit.Actor{Type: audit.User, ID: directory.UUIDString(known.UserID), Realm: known.Tenant},
			Target: audit.Target{Type: "token", ID: known.ID}, Details: map[string]any{"reason": result},
		})
	}
	return ErrInvalid
}
