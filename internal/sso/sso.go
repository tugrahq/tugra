// Package sso keeps the single sign-on sessions of browsers. A user who signs
// in gets one session and a cookie; the authorization endpoint finds the
// session through the cookie and starts a session for each client from it. The
// client sessions belong to the single sign-on session: when it is ended, they
// end and their refresh tokens stop working. When it only runs out, the client
// sessions with offline_access stay.
package sso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/i18n"
	"github.com/tugrahq/tugra/internal/suspicious"
)

var (
	// ErrNoSession is returned when there is no usable session: no cookie, an
	// unknown token, a token of another tenant, a session that ended or ran out,
	// or a user who is not active. The cases are not told apart.
	ErrNoSession = errors.New("no single sign-on session")

	errBadURL = errors.New("sso: the public URL must be an absolute http or https URL")
)

// retention is how long a session that ended is kept before it is deleted.
const retention = 30 * 24 * time.Hour

// Session is a single sign-on session that is valid.
type Session struct {
	ID     pgtype.UUID
	UserID pgtype.UUID
	// AuthTime is when the user signed in. It is the auth_time of the ID token.
	AuthTime time.Time
	// Age is how long ago the user signed in, by the clock of the database. The
	// authorization endpoint compares it with max_age.
	Age time.Duration
	// AMR is how the user signed in, as the amr claim names the methods.
	AMR []string
	// IDP is the provider that signed the user in (google or apple), empty for
	// a sign-in with a password.
	IDP string
}

// UsedSecondFactor reports whether the user proved a second factor in the
// session, which the amr value mfa says.
func (s Session) UsedSecondFactor() bool { return slices.Contains(s.AMR, MFA) }

// The amr values of RFC 8176 that a session can have.
const (
	// Password is the method of every sign-in.
	Password = "pwd"
	// MFA says that more than one factor was used.
	MFA = "mfa"
	// Federated is the method of a sign-in with an external provider.
	Federated = "fed"
)

// Service manages the single sign-on sessions of every tenant.
type Service struct {
	pool    *pgxpool.Pool
	cookies Cookies
	watch   *suspicious.Detector
}

// WatchSignIns makes the service tell d of every sign-in that it establishes,
// which is each sign-in in the browser. Set it before the service is used.
func (s *Service) WatchSignIns(d *suspicious.Detector) { s.watch = d }

// NewService returns a Service whose cookies follow publicURL.
func NewService(pool *pgxpool.Pool, publicURL string) (*Service, error) {
	cookies, err := NewCookies(publicURL)
	if err != nil {
		return nil, err
	}
	return &Service{pool: pool, cookies: cookies}, nil
}

// Establish records a sign-in of the user and sends the cookie. A new token is
// made on every sign-in, so a token that was there before is of no use to
// whoever planted it. Call Replace for the session that the browser had before,
// if there was one. It returns directory.ErrNotFound unless the user is active.
func (s *Service) Establish(ctx context.Context, w http.ResponseWriter, tenant string, userID pgtype.UUID) (Session, error) {
	return s.EstablishFor(ctx, w, tenant, userID, SignIn{})
}

// SignIn describes a sign-in that was made elsewhere, by the application at the
// login_url of a client.
type SignIn struct {
	// AuthTime is when the user signed in there. The zero value is now, and a
	// time after now counts as now.
	AuthTime time.Time
	// Context is a JSON object that is kept with the session, or nil.
	Context []byte
	// AMR is how the user signed in. Without it, with a password.
	AMR []string
	// IDP is the external provider that signed the user in, empty if none.
	IDP string
	// Epoch is the SessionEpoch of the user as the proof of the sign-in read
	// them. The session does not start if the sessions of the user ended since.
	Epoch int64
}

// EstablishFor is Establish for a sign-in that was made elsewhere.
func (s *Service) EstablishFor(ctx context.Context, w http.ResponseWriter, tenant string, userID pgtype.UUID, in SignIn) (Session, error) {
	settings, err := directory.GetSessionSettings(ctx, s.pool, tenant)
	if err != nil {
		return Session{}, err
	}
	token := newToken()
	amr := in.AMR
	if len(amr) == 0 {
		amr = []string{Password}
	}
	row, err := dbgen.New(s.pool).EstablishSSOSession(ctx, dbgen.EstablishSSOSessionParams{
		TenantID: tenant, UserID: userID, TokenHash: hash(token), SessionEpoch: in.Epoch, LoginContext: in.Context, Amr: slices.Clone(amr),
		AuthTime: pgtype.Timestamptz{Time: in.AuthTime, Valid: !in.AuthTime.IsZero()},
		Idp:      pgtype.Text{String: in.IDP, Valid: in.IDP != ""},
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, directory.ErrNotFound
	}
	if err != nil {
		return Session{}, err
	}
	s.cookies.Set(w, tenant, token, settings.SSOMax)
	// Emails follow the language of the last sign-in in a browser. A browser
	// that asked for none leaves it as it is.
	if locale := i18n.LocaleOf(ctx); locale != "" {
		if err := dbgen.New(s.pool).SetUserLocale(ctx, dbgen.SetUserLocaleParams{TenantID: tenant, ID: userID, Locale: locale}); err != nil {
			return Session{}, fmt.Errorf("sso: keep the language: %w", err)
		}
	}
	s.watch.SignedIn(ctx, tenant, userID, amr)
	return Session{ID: row.ID, UserID: userID, AuthTime: row.AuthTime.Time, AMR: slices.Clone(amr), IDP: in.IDP}, nil
}

// FromRequest returns the session that the cookie of the request names. It
// changes nothing, so a GET request can use it. It returns ErrNoSession if
// there is none.
func (s *Service) FromRequest(ctx context.Context, r *http.Request, tenant string) (Session, error) {
	token := s.cookies.Token(r)
	if token == "" {
		return Session{}, ErrNoSession
	}
	row, err := dbgen.New(s.pool).FindSSOSession(ctx, dbgen.FindSSOSessionParams{TenantID: tenant, TokenHash: hash(token)})
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, err
	}
	return Session{ID: row.ID, UserID: row.UserID, AuthTime: row.AuthTime.Time, Age: row.Now.Time.Sub(row.AuthTime.Time), AMR: row.Amr, IDP: row.Idp.String}, nil
}

// SetAMR changes how the user signed in, for a user who proved a second factor
// in the session. It reports whether an open session changed.
func (s *Service) SetAMR(ctx context.Context, tenant string, id pgtype.UUID, amr []string) (bool, error) {
	n, err := dbgen.New(s.pool).SetSSOSessionAMR(ctx, dbgen.SetSSOSessionAMRParams{TenantID: tenant, ID: id, Amr: slices.Clone(amr)})
	return n > 0, err
}

// Touch records that the session was used, which keeps it from the idle
// timeout. The longest lifetime does not move.
func (s *Service) Touch(ctx context.Context, tenant string, id pgtype.UUID) error {
	_, err := dbgen.New(s.pool).TouchSSOSession(ctx, dbgen.TouchSSOSessionParams{TenantID: tenant, ID: id})
	return err
}

// End ends the session and the sessions of the clients that belong to it. A
// session that is gone or has ended is not an error.
func (s *Service) End(ctx context.Context, tenant string, id pgtype.UUID) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if _, err := q.EndSSOSession(ctx, dbgen.EndSSOSessionParams{TenantID: tenant, ID: id}); err != nil {
			return err
		}
		return q.EndSSOClientSessions(ctx, dbgen.EndSSOClientSessionsParams{TenantID: tenant, SsoSessionID: id})
	})
}

// Replace ends the session that the browser had before, once next was
// established in it. If both are of the same user, the client sessions with
// offline_access stay and belong to next from then on.
func (s *Service) Replace(ctx context.Context, tenant string, previous, next pgtype.UUID) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if _, err := q.EndSSOSession(ctx, dbgen.EndSSOSessionParams{TenantID: tenant, ID: previous}); err != nil {
			return err
		}
		if err := q.MoveOfflineSessions(ctx, dbgen.MoveOfflineSessionsParams{TenantID: tenant, PreviousID: previous, NextID: next}); err != nil {
			return err
		}
		return q.EndSSOClientSessions(ctx, dbgen.EndSSOClientSessionsParams{TenantID: tenant, SsoSessionID: previous})
	})
}

// Forget tells the browser to drop the cookie. It does not end the session.
func (s *Service) Forget(w http.ResponseWriter, tenant string) {
	s.cookies.Clear(w, tenant)
}

// Cookies returns the cookie settings, for code that sets the cookie itself.
func (s *Service) Cookies() Cookies { return s.cookies }

// Purge ends the sessions that ran out, with the sessions of their clients that
// have no offline_access, and deletes the ones that ended long ago and have no
// open client session. Ended client sessions stay until their own clean-up and
// lose the link.
func Purge(ctx context.Context, pool *pgxpool.Pool) error {
	q := dbgen.New(pool)
	if _, err := q.EndExpiredSSOSessions(ctx); err != nil {
		return fmt.Errorf("sso: end expired sessions: %w", err)
	}
	if _, err := q.DeleteOldSSOSessions(ctx, retention.Seconds()); err != nil {
		return fmt.Errorf("sso: delete old sessions: %w", err)
	}
	return nil
}

// newToken returns a random token. It is long and random, so a plain SHA-256
// hash is enough to store.
func newToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}

func hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}
