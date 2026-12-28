// Package panelsession keeps the sessions of the admin panel. A user signs in
// to the panel with a password and, if they have one, a second factor. The
// panel then holds no token: the session lives in the database, and the browser
// holds a cookie that names it. The management API accepts the cookie as its one
// exception to access tokens, and then asks for more than a token does: a
// request that changes something must carry a token of the session in a header
// and come from a page of Tugra itself.
//
// A session belongs to a realm, the tenant of the user or system, and that
// realm decides what the API allows, exactly as the issuer of a token does.
package panelsession

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/suspicious"
)

const (
	// IdleTimeout is how long a session lives without a request.
	IdleTimeout = 30 * time.Minute
	// MaxLifetime is how long a session lives at most, whatever the use. The
	// administrator signs in again after it.
	MaxLifetime = 8 * time.Hour
	// CSRFHeader carries the token of the session in a request that changes
	// something.
	CSRFHeader = "X-CSRF-Token"

	// touchEvery is how often a session that is in use writes its time. It is
	// far below the idle timeout.
	touchEvery = time.Minute
	// retention is how long a session that ended is kept before it is deleted.
	retention = 30 * 24 * time.Hour
)

// Audit actions of the panel.
const (
	ActionSignIn     = "panel.sign_in"
	ActionSignOut    = "panel.sign_out"
	ActionSessionEnd = "panel.session_end"
)

var (
	// ErrNoSession is returned when there is no usable session: no cookie, an
	// unknown token, a session that ended or ran out, a user who is not active
	// or who may no longer use the panel. The cases are not told apart.
	ErrNoSession = errors.New("no admin panel session")
	// ErrCSRF is returned for a request that carries the cookie of a session and
	// does not prove that it comes from the panel.
	ErrCSRF = errors.New("the request does not come from the admin panel")
)

// Session is a session that is valid now.
type Session struct {
	ID pgtype.UUID
	// Realm is the tenant of the user, or system.
	Realm  string
	UserID pgtype.UUID
	// AMR is how the user signed in, as the amr claim of RFC 8176 names the methods.
	AMR []string
	// CreatedAt is the time of the sign-in.
	CreatedAt, LastUsedAt time.Time
	// Access is what the user holds now, read for this request.
	Access directory.Access
}

// Subject is the id of the user.
func (s Session) Subject() string { return directory.UUIDString(s.UserID) }

// EndsAt is when the session ends if it is not used again: the idle timeout, or
// the longest lifetime if that comes first.
func (s Session) EndsAt() time.Time {
	return minTime(s.LastUsedAt.Add(IdleTimeout), s.CreatedAt.Add(MaxLifetime))
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// Options are what the service needs.
type Options struct {
	Pool *pgxpool.Pool
	// PublicURL is TUGRA_PUBLIC_URL. Cookie attributes and the origin that
	// requests must come from follow it, never the request.
	PublicURL string
	// CSRFKeys sign the tokens of the sessions. The first one signs, all of them
	// are accepted.
	CSRFKeys [][]byte
	Audit    *audit.Recorder
	Logger   *slog.Logger
	// Watch, if set, is told of every sign-in to the panel.
	Watch *suspicious.Detector
}

// Service manages the panel sessions of every realm.
type Service struct {
	o    Options
	csrf page.CSRF
	name string
	path string
	// secure is false only for plain HTTP at a loopback address.
	secure bool
}

// NewService returns a Service.
func NewService(o Options) (*Service, error) {
	cookies, err := sso.NewCookies(o.PublicURL)
	if err != nil {
		return nil, err
	}
	s := &Service{o: o, csrf: page.NewCSRF(o.CSRFKeys...), secure: cookies.Secure()}
	switch {
	case !s.secure:
		s.name, s.path = "tugra_panel", cookies.PathPrefix()+"/"
	case cookies.PathPrefix() == "":
		// The prefix __Host- makes a browser refuse the cookie unless it is
		// Secure, has no Domain and has the path /, so that no other host of the
		// site and no other path can plant or replace it. It needs the path /,
		// which is also what a Tugra at the root of its host would use.
		s.name, s.path = "__Host-tugra_panel", "/"
	default:
		// Under a path prefix the path cannot be /, and the browser would refuse
		// the prefix __Host-. __Secure- still demands Secure.
		s.name, s.path = "__Secure-tugra_panel", cookies.PathPrefix()+"/"
	}
	return s, nil
}

// CookieName is the name of the session cookie.
func (s *Service) CookieName() string { return s.name }

// Qualifies reports whether a user with access may use the panel: every user of
// the system realm may, a user of a tenant only with a permission of Tugra.
// Both are checked again at every request.
func Qualifies(realm string, access directory.Access) bool {
	return realm == directory.SystemTenant || slices.ContainsFunc(access.Permissions, func(p string) bool {
		return strings.HasPrefix(p, directory.ManagementPrefix)
	})
}

// Start opens a session for a user who has signed in and sends the cookie. The
// token is new at every sign-in, so one that was there before is of no use to
// whoever planted it, and the session that the browser had is ended. amr says
// how the user signed in. It returns directory.ErrNotFound unless the user is
// active.
func (s *Service) Start(ctx context.Context, w http.ResponseWriter, r *http.Request, realm string, user pgtype.UUID, epoch int64, amr []string) (Session, error) {
	token := newToken()
	q := dbgen.New(s.o.Pool)
	row, err := q.StartPanelSession(ctx, dbgen.StartPanelSessionParams{SessionEpoch: epoch, TenantID: realm, UserID: user, TokenHash: hash(token), Amr: slices.Clone(amr)})
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, directory.ErrNotFound
	}
	if err != nil {
		return Session{}, err
	}
	if previous, ok := s.previous(ctx, r); ok {
		if _, err := q.EndPanelSession(ctx, dbgen.EndPanelSessionParams{TenantID: previous.Realm, ID: previous.ID}); err != nil {
			s.o.Logger.Error("cannot end the earlier panel session", "error", err.Error())
		}
	}
	http.SetCookie(w, s.cookie(token, int(MaxLifetime.Seconds())))
	s.o.Watch.SignedIn(ctx, realm, user, amr)
	return Session{ID: row.ID, Realm: realm, UserID: user, AMR: slices.Clone(amr), CreatedAt: row.CreatedAt.Time, LastUsedAt: row.CreatedAt.Time}, nil
}

// previous finds the session of the cookie of the request, if there is a usable
// one.
func (s *Service) previous(ctx context.Context, r *http.Request) (Session, bool) {
	row, ok := s.find(ctx, r)
	if !ok {
		return Session{}, false
	}
	return Session{ID: row.ID, Realm: row.TenantID}, true
}

func (s *Service) find(ctx context.Context, r *http.Request) (dbgen.FindPanelSessionRow, bool) {
	token := s.token(r)
	if token == "" {
		return dbgen.FindPanelSessionRow{}, false
	}
	row, err := dbgen.New(s.o.Pool).FindPanelSession(ctx, dbgen.FindPanelSessionParams{
		TokenHash: hash(token), IdleSeconds: IdleTimeout.Seconds(), MaxSeconds: MaxLifetime.Seconds(),
	})
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			s.o.Logger.Error("cannot read the panel session", "error", err.Error())
		}
		return dbgen.FindPanelSessionRow{}, false
	}
	return row, true
}

// Resolve returns the session that the cookie of the request names, with what
// the user holds now, and counts the request as use. It changes nothing else, so
// a GET request can use it. It returns ErrNoSession if there is no usable
// session. A user who no longer holds a permission of Tugra loses the session,
// which is recorded.
func (s *Service) Resolve(ctx context.Context, r *http.Request) (Session, error) {
	row, ok := s.find(ctx, r)
	if !ok {
		return Session{}, ErrNoSession
	}
	sess := Session{ID: row.ID, Realm: row.TenantID, UserID: row.UserID, AMR: row.Amr, CreatedAt: row.CreatedAt.Time, LastUsedAt: row.LastUsedAt.Time}
	access, err := directory.UserAccess(ctx, s.o.Pool, sess.Realm, sess.UserID)
	if errors.Is(err, directory.ErrNotFound) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, err
	}
	if !Qualifies(sess.Realm, access) {
		ended, err := s.end(ctx, sess)
		if err != nil {
			return Session{}, err
		}
		if ended {
			s.RecordEnd(ctx, sess.Realm, sess.Subject(), sess.ID, "permission_lost")
		}
		return Session{}, ErrNoSession
	}
	sess.Access = access
	if _, err := dbgen.New(s.o.Pool).TouchPanelSession(ctx, dbgen.TouchPanelSessionParams{TenantID: sess.Realm, ID: sess.ID, EverySeconds: touchEvery.Seconds()}); err != nil {
		// The session is valid. Failing to note the use is not worth an error.
		s.o.Logger.Error("cannot note the use of a panel session", "error", err.Error())
	}
	return sess, nil
}

// End ends the session. It reports whether this call ended it.
func (s *Service) End(ctx context.Context, sess Session) (bool, error) { return s.end(ctx, sess) }

func (s *Service) end(ctx context.Context, sess Session) (bool, error) {
	n, err := dbgen.New(s.o.Pool).EndPanelSession(ctx, dbgen.EndPanelSessionParams{TenantID: sess.Realm, ID: sess.ID})
	return n > 0, err
}

// Forget tells the browser to drop the cookie. It does not end the session.
func (s *Service) Forget(w http.ResponseWriter) {
	http.SetCookie(w, s.cookie("", -1))
}

func (s *Service) cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: s.name, Value: value, Path: s.path, MaxAge: maxAge,
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode,
	}
}

// HasCookie reports whether the request carries a session cookie, whether or
// not it works. The management API takes a request with the cookie and without
// an Authorization header as one of the panel.
func (s *Service) HasCookie(r *http.Request) bool {
	_, err := r.Cookie(s.name)
	return err == nil
}

func (s *Service) token(r *http.Request) string {
	cookie, err := r.Cookie(s.name)
	if err != nil || !validToken(cookie.Value) {
		return ""
	}
	return cookie.Value
}

// tokenLength is the length of a token as the cookie holds it: 32 random bytes
// in unpadded base64url.
const tokenLength = 43

func validToken(v string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(v)
	return err == nil && len(v) == tokenLength && len(raw) == 32
}

// SameOrigin reports whether a request that has no session yet comes from a
// page of Tugra. The sign-in uses it.
func (s *Service) SameOrigin(r *http.Request) bool { return page.SameOrigin(r, s.o.PublicURL) }

// CSRFToken is the token that the panel sends in the header CSRFHeader. It is a
// keyed hash of the session, so it needs no storage and works on every replica.
// A page learns it from the answer of the sign-in or of the session, which only
// the page of Tugra itself can read: CORS stays closed.
func (s *Service) CSRFToken(sess Session) string {
	return s.csrf.Token(sess.Realm, bound(sess))
}

func bound(sess Session) string { return "panel:" + hex.EncodeToString(sess.ID.Bytes[:]) }

// Verify checks that a request that carries the cookie of the session comes from
// the panel. The cookie is SameSite=Strict, so a browser does not send it with
// a request from another site. This is the second line, and the first for
// requests from the same site but another origin, such as a sibling host.
//
//   - The browser has to say that the request is from the same origin. A cross
//     origin request is refused, whatever its method; the one exception is a
//     page that is opened by typing the address, which the browser marks "none",
//     for a request that only reads.
//   - A request that is not GET or HEAD has to come from the origin of the public
//     URL (Origin or Sec-Fetch-Site; a request that shows neither is refused)
//     and has to carry the token of the session.
func (s *Service) Verify(r *http.Request, sess Session) error {
	safe := r.Method == http.MethodGet || r.Method == http.MethodHead
	site := r.Header.Get("Sec-Fetch-Site")
	if site != "" && site != "same-origin" && (!safe || site != "none") {
		return ErrCSRF
	}
	if safe {
		return nil
	}
	if !page.SameOrigin(r, s.o.PublicURL) || !s.csrf.Valid(sess.Realm, bound(sess), r.Header.Get(CSRFHeader)) {
		return ErrCSRF
	}
	return nil
}

// RecordEnd records that a session ended by itself: it ran out, or its user lost
// the right to use the panel. reason is idle, longest or permission_lost. Nobody
// acted, so the actor is anonymous and the user is in the details.
func (s *Service) RecordEnd(ctx context.Context, realm, user string, id pgtype.UUID, reason string) {
	s.o.Audit.Record(ctx, audit.Event{
		Tenant: realm, Action: ActionSessionEnd, Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.Anonymous, Realm: realm},
		Target:  audit.Target{Type: "panel_session", ID: directory.UUIDString(id)},
		Details: map[string]any{"user": user, "reason": reason},
	})
}

// Purge ends the sessions that ran out, records each, and deletes the ones that
// ended long ago.
func (s *Service) Purge(ctx context.Context) error {
	q := dbgen.New(s.o.Pool)
	ended, err := q.EndExpiredPanelSessions(ctx, dbgen.EndExpiredPanelSessionsParams{IdleSeconds: IdleTimeout.Seconds(), MaxSeconds: MaxLifetime.Seconds()})
	if err != nil {
		return err
	}
	for _, e := range ended {
		reason := "idle"
		if e.Longest {
			reason = "longest"
		}
		s.RecordEnd(ctx, e.TenantID, directory.UUIDString(e.UserID), e.ID, reason)
	}
	_, err = q.DeleteOldPanelSessions(ctx, retention.Seconds())
	return err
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
