package sso_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/suspicious"
	"github.com/tugrahq/tugra/internal/token"
)

const (
	publicURL = "https://id.example.com"
	issuerURL = publicURL + "/t/acme"
)

var ctx = context.Background()

type fixture struct {
	pool     *pgxpool.Pool
	sso      *sso.Service
	sessions *session.Service
	user     directory.User
	client   directory.Client
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	pool, err := db.Open(ctx, dbtest.New(t), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.Migrate(ctx, pool))
	for _, tenant := range []string{"acme", "beta"} {
		must(directory.CreateTenant(ctx, pool, tenant, tenant))
	}
	f := fixture{pool: pool, client: directory.Client{ID: "web", Grants: []string{directory.GrantDirectSignIn, directory.GrantRefreshToken}}}
	must(directory.CreateClient(ctx, pool, "acme", f.client))
	f.user, err = directory.CreateUser(ctx, pool, "acme", directory.NewUser{
		Profile: directory.Profile{Email: "ada@acme.com", Name: "Ada"}, Password: "correct horse battery"})
	must(err)
	box, err := encrypt.New(bytes.Repeat([]byte{7}, 32))
	must(err)
	f.sessions = session.NewService(pool, box, token.NewIssuer(keys.NewStore(pool, box)))
	f.sso, err = sso.NewService(pool, publicURL)
	must(err)
	return f
}

// signIn establishes a session for the user and returns it with the request
// that the browser sends afterwards.
func (f fixture) signIn(t *testing.T) (sso.Session, *http.Request) {
	t.Helper()
	rec := httptest.NewRecorder()
	s, err := f.sso.Establish(ctx, rec, "acme", f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	return s, requestWith(t, rec)
}

func requestWith(t *testing.T, rec *httptest.ResponseRecorder) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/t/acme/authorize", nil)
	for _, c := range rec.Result().Cookies() {
		r.AddCookie(c)
	}
	return r
}

func (f fixture) find(r *http.Request) (sso.Session, error) {
	return f.sso.FromRequest(ctx, r, "acme")
}

func (f fixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(ctx, query, args...); err != nil {
		t.Fatal(err)
	}
}

func (f fixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// clientSession starts a client session in the single sign-on session and
// returns its tokens.
func (f fixture) clientSession(t *testing.T, id pgtype.UUID) session.Tokens {
	t.Helper()
	tokens, _, err := f.sessions.StartInSSO(ctx, "acme", issuerURL, f.user, f.client, f.client.TokenAudience(), id, []string{"openid", session.OfflineAccess}, session.Login{})
	if err != nil {
		t.Fatal(err)
	}
	return tokens
}

// signInSession starts a client session without offline_access that still has a
// refresh token, so that the check at refresh time can be seen. The browser flow
// does not hand one out.
func (f fixture) signInSession(t *testing.T, id pgtype.UUID) session.Tokens {
	t.Helper()
	tokens, sid, err := f.sessions.StartInSSO(ctx, "acme", issuerURL, f.user, f.client, f.client.TokenAudience(), id, []string{"openid", session.OfflineAccess}, session.Login{})
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, "UPDATE sessions SET scopes = '{openid}' WHERE id = $1", sid)
	return tokens
}

func (f fixture) refreshWorks(t *testing.T, refresh string) bool {
	t.Helper()
	_, err := f.sessions.Refresh(ctx, "acme", issuerURL, f.client, refresh)
	if err != nil && !errors.Is(err, session.ErrInvalidGrant) {
		t.Fatal(err)
	}
	return err == nil
}

func TestEstablishAndRead(t *testing.T) {
	f := newFixture(t)
	before := time.Now().Add(-time.Second)
	established, r := f.signIn(t)
	found, err := f.find(r)
	if err != nil {
		t.Fatal(err)
	}
	if found.ID != established.ID || found.UserID != f.user.ID || !found.AuthTime.Equal(established.AuthTime) {
		t.Errorf("established %+v found %+v", established, found)
	}
	if found.AuthTime.Before(before) || found.Age < 0 || found.Age > time.Minute {
		t.Errorf("auth time %v age %v", found.AuthTime, found.Age)
	}
	// Reading changes nothing.
	var used1, used2 time.Time
	_ = f.pool.QueryRow(ctx, "SELECT last_used_at FROM sso_sessions").Scan(&used1)
	if _, err := f.find(r); err != nil {
		t.Fatal(err)
	}
	_ = f.pool.QueryRow(ctx, "SELECT last_used_at FROM sso_sessions").Scan(&used2)
	if !used1.Equal(used2) {
		t.Error("reading a session touched it")
	}
	if _, err := f.find(httptest.NewRequest(http.MethodGet, "/", nil)); !errors.Is(err, sso.ErrNoSession) {
		t.Errorf("no cookie: %v", err)
	}
}

func TestEachSignInGetsNewToken(t *testing.T) {
	f := newFixture(t)
	first, r1 := f.signIn(t)
	second, r2 := f.signIn(t)
	if first.ID == second.ID || r1.Header.Get("Cookie") == r2.Header.Get("Cookie") {
		t.Error("a sign-in reused the session or the token")
	}
	if _, err := f.find(r1); err != nil {
		t.Errorf("an older session stays until it is ended: %v", err)
	}
}

func TestTokenIsStoredHashed(t *testing.T) {
	f := newFixture(t)
	_, r := f.signIn(t)
	cookie, _ := r.Cookie("__Secure-tugra_sso")
	var stored []byte
	if err := f.pool.QueryRow(ctx, "SELECT token_hash FROM sso_sessions").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if len(stored) != 32 || bytes.Contains(stored, []byte(cookie.Value)) {
		t.Errorf("stored %x", stored)
	}
	var found int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM sso_sessions s WHERE s::text LIKE '%' || $1 || '%'", cookie.Value).Scan(&found); err != nil || found != 0 {
		t.Errorf("the token is readable in the row: %d %v", found, err)
	}
}

func TestCookieAttributes(t *testing.T) {
	for name, tc := range map[string]struct {
		url    string
		cookie string
		secure bool
		path   string
	}{
		"https":               {"https://id.example.com", "__Secure-tugra_sso", true, "/t/acme"},
		"https with a path":   {"https://example.com/auth/", "__Secure-tugra_sso", true, "/auth/t/acme"},
		"http at localhost":   {"http://localhost:8080", "tugra_sso", false, "/t/acme"},
		"http at 127.0.0.1":   {"http://127.0.0.1:8080", "tugra_sso", false, "/t/acme"},
		"http at ::1":         {"http://[::1]:8080", "tugra_sso", false, "/t/acme"},
		"http at a name":      {"http://id.example.com", "__Secure-tugra_sso", true, "/t/acme"},
		"http at a lookalike": {"http://localhost.example.com", "__Secure-tugra_sso", true, "/t/acme"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			service, err := sso.NewService(f.pool, tc.url)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			if _, err := service.Establish(ctx, rec, "acme", f.user.ID); err != nil {
				t.Fatal(err)
			}
			cookies := rec.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("%d cookies", len(cookies))
			}
			c := cookies[0]
			if c.Name != tc.cookie || c.Secure != tc.secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != tc.path || c.Domain != "" {
				t.Errorf("%+v", c)
			}
			if c.MaxAge != 24*3600 {
				t.Errorf("max age %d, want the longest lifetime", c.MaxAge)
			}
			if !strings.HasPrefix(c.Name, "__Secure-") && c.Secure {
				t.Error("a secure cookie without the prefix")
			}
		})
	}
	if _, err := sso.NewService(nil, "not a url"); err == nil {
		t.Error("a bad public URL was accepted")
	}
}

func TestLifetimeFollowsTenantSettings(t *testing.T) {
	f := newFixture(t)
	settings := directory.DefaultSettings
	settings.SSOIdle, settings.SSOMax = 2*time.Hour, 5*time.Hour
	if err := directory.UpdateSettings(ctx, f.pool, "acme", settings); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if _, err := f.sso.Establish(ctx, rec, "acme", f.user.ID); err != nil {
		t.Fatal(err)
	}
	if got := rec.Result().Cookies()[0].MaxAge; got != 5*3600 {
		t.Errorf("max age %d", got)
	}
}

func TestIdleTimeout(t *testing.T) {
	f := newFixture(t)
	s, r := f.signIn(t)
	// Used 7 hours ago: still inside the 8 hours of idle time, and a use renews it.
	f.exec(t, "UPDATE sso_sessions SET last_used_at = now() - interval '7 hours'")
	if _, err := f.find(r); err != nil {
		t.Fatal(err)
	}
	if err := f.sso.Touch(ctx, "acme", s.ID); err != nil {
		t.Fatal(err)
	}
	f.exec(t, "UPDATE sso_sessions SET last_used_at = last_used_at - interval '7 hours'")
	if _, err := f.find(r); err != nil {
		t.Errorf("a touched session ran out: %v", err)
	}
	f.exec(t, "UPDATE sso_sessions SET last_used_at = now() - interval '9 hours'")
	if _, err := f.find(r); !errors.Is(err, sso.ErrNoSession) {
		t.Errorf("idle: %v", err)
	}
}

func TestLongestLifetime(t *testing.T) {
	f := newFixture(t)
	s, r := f.signIn(t)
	f.exec(t, "UPDATE sso_sessions SET created_at = now() - interval '23 hours'")
	if err := f.sso.Touch(ctx, "acme", s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.find(r); err != nil {
		t.Fatal(err)
	}
	f.exec(t, "UPDATE sso_sessions SET created_at = now() - interval '25 hours'")
	if err := f.sso.Touch(ctx, "acme", s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.find(r); !errors.Is(err, sso.ErrNoSession) {
		t.Errorf("use does not extend the longest lifetime: %v", err)
	}
}

func TestAgeFollowsAuthTime(t *testing.T) {
	f := newFixture(t)
	_, r := f.signIn(t)
	f.exec(t, "UPDATE sso_sessions SET auth_time = now() - interval '10 minutes'")
	s, err := f.find(r)
	if err != nil || s.Age < 10*time.Minute || s.Age > 11*time.Minute {
		t.Errorf("%+v %v", s, err)
	}
}

func TestCookieOfAnotherTenantIsNotAccepted(t *testing.T) {
	f := newFixture(t)
	_, r := f.signIn(t)
	if _, err := f.sso.FromRequest(ctx, r, "beta"); !errors.Is(err, sso.ErrNoSession) {
		t.Errorf("another tenant: %v", err)
	}
	if _, err := f.sso.FromRequest(ctx, r, "nobody"); !errors.Is(err, sso.ErrNoSession) {
		t.Errorf("unknown tenant: %v", err)
	}
}

func TestForeignAndMalformedCookies(t *testing.T) {
	f := newFixture(t)
	_, r := f.signIn(t)
	cookie, _ := r.Cookie("__Secure-tugra_sso")
	for name, value := range map[string]string{
		"another token": strings.Repeat("A", 43),
		"truncated":     cookie.Value[:42],
		"extended":      cookie.Value + "A",
		"padded":        cookie.Value[:42] + "=",
		"empty":         "",
	} {
		bad := httptest.NewRequest(http.MethodGet, "/", nil)
		bad.AddCookie(&http.Cookie{Name: cookie.Name, Value: value})
		if _, err := f.find(bad); !errors.Is(err, sso.ErrNoSession) {
			t.Errorf("%s: %v", name, err)
		}
	}
	other := httptest.NewRequest(http.MethodGet, "/", nil)
	other.AddCookie(&http.Cookie{Name: "tugra_sso", Value: cookie.Value})
	if _, err := f.find(other); !errors.Is(err, sso.ErrNoSession) {
		t.Errorf("a cookie under the plain name: %v", err)
	}
}

func TestEstablishNeedsActiveUser(t *testing.T) {
	f := newFixture(t)
	if err := directory.SetState(ctx, f.pool, "acme", f.user.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if _, err := f.sso.Establish(ctx, rec, "acme", f.user.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("suspended: %v", err)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Error("a cookie was sent")
	}
	if _, err := f.sso.Establish(ctx, httptest.NewRecorder(), "nobody", f.user.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("unknown tenant: %v", err)
	}
	if n := f.count(t, "SELECT count(*) FROM sso_sessions"); n != 0 {
		t.Errorf("%d sessions", n)
	}
}

func TestEndEndsClientSessions(t *testing.T) {
	f := newFixture(t)
	s, r := f.signIn(t)
	other, _ := f.signIn(t)
	first, second := f.clientSession(t, s.ID), f.clientSession(t, s.ID)
	untouched := f.clientSession(t, other.ID)
	direct, err := f.sessions.Start(ctx, "acme", issuerURL, f.user, f.client, f.client.TokenAudience())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.sso.End(ctx, "acme", s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.find(r); !errors.Is(err, sso.ErrNoSession) {
		t.Errorf("the session works after it ended: %v", err)
	}
	if f.refreshWorks(t, first.Refresh) || f.refreshWorks(t, second.Refresh) {
		t.Error("a refresh token of an ended session works")
	}
	if !f.refreshWorks(t, untouched.Refresh) || !f.refreshWorks(t, direct.Refresh) {
		t.Error("another session ended with it")
	}
	if err := f.sso.End(ctx, "acme", s.ID); err != nil {
		t.Errorf("ending twice: %v", err)
	}
	if err := f.sso.End(ctx, "beta", other.ID); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, "SELECT count(*) FROM sso_sessions WHERE ended_at IS NULL"); n != 1 {
		t.Errorf("another tenant ended a session: %d open", n)
	}
}

func TestClientSessionKeepsAuthTime(t *testing.T) {
	f := newFixture(t)
	s, _ := f.signIn(t)
	f.exec(t, "UPDATE sso_sessions SET auth_time = now() - interval '5 minutes'")
	f.clientSession(t, s.ID)
	if n := f.count(t, "SELECT count(*) FROM sessions WHERE sso_session_id = $1 AND auth_time = (SELECT auth_time FROM sso_sessions)", s.ID); n != 1 {
		t.Errorf("%d client sessions with the auth time of the sign-in", n)
	}
	direct, err := f.sessions.Start(ctx, "acme", issuerURL, f.user, f.client, f.client.TokenAudience())
	if err != nil || direct.Access == "" {
		t.Fatal(err)
	}
	if n := f.count(t, "SELECT count(*) FROM sessions WHERE sso_session_id IS NULL AND auth_time IS NULL"); n != 1 {
		t.Errorf("%d direct sessions without a link", n)
	}
}

func TestClientSessionNeedsOpenSessionOfTheUser(t *testing.T) {
	f := newFixture(t)
	s, _ := f.signIn(t)
	grace, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{
		Profile: directory.Profile{Email: "grace@acme.com", Name: "Grace"}, Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	start := func(user directory.User, id pgtype.UUID) error {
		_, _, err := f.sessions.StartInSSO(ctx, "acme", issuerURL, user, f.client, f.client.TokenAudience(), id, []string{"openid"}, session.Login{})
		return err
	}
	if err := start(grace, s.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("the session of another user: %v", err)
	}
	if err := start(f.user, pgtype.UUID{}); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("no session: %v", err)
	}
	if err := f.sso.End(ctx, "acme", s.ID); err != nil {
		t.Fatal(err)
	}
	if err := start(f.user, s.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("an ended session: %v", err)
	}
	if n := f.count(t, "SELECT count(*) FROM sessions"); n != 0 {
		t.Errorf("%d client sessions were left", n)
	}
}

// The session ends with every change that takes the access from the user.
func TestEndByChangesOfTheUser(t *testing.T) {
	changes := map[string]func(f fixture) error{
		"password set": func(f fixture) error {
			return directory.SetPassword(ctx, f.pool, "acme", f.user.ID, "another long password")
		},
		"suspended": func(f fixture) error { return directory.SetState(ctx, f.pool, "acme", f.user.ID, "suspended") },
		"deleted":   func(f fixture) error { return directory.SetState(ctx, f.pool, "acme", f.user.ID, "deleted") },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			s, r := f.signIn(t)
			tokens := f.clientSession(t, s.ID)
			if err := change(f); err != nil {
				t.Fatal(err)
			}
			if _, err := f.find(r); !errors.Is(err, sso.ErrNoSession) {
				t.Errorf("the session works: %v", err)
			}
			if n := f.count(t, "SELECT count(*) FROM sso_sessions WHERE ended_at IS NULL"); n != 0 {
				t.Errorf("%d sessions stay open", n)
			}
			if f.refreshWorks(t, tokens.Refresh) {
				t.Error("the refresh token works")
			}
		})
	}
}

// A user who is not active has no session even if a change did not end it.
func TestInactiveUserHasNoSession(t *testing.T) {
	f := newFixture(t)
	_, r := f.signIn(t)
	f.exec(t, "UPDATE users SET state = 'suspended'")
	if _, err := f.find(r); !errors.Is(err, sso.ErrNoSession) {
		t.Errorf("%v", err)
	}
}

func TestUserOfAnotherTenantIsUnaffected(t *testing.T) {
	f := newFixture(t)
	other, err := directory.CreateUser(ctx, f.pool, "beta", directory.NewUser{
		Profile: directory.Profile{Email: "ada@acme.com", Name: "Ada"}, Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.sso.Establish(ctx, httptest.NewRecorder(), "beta", other.ID); err != nil {
		t.Fatal(err)
	}
	f.signIn(t)
	if err := directory.SetPassword(ctx, f.pool, "acme", f.user.ID, "another long password"); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, "SELECT count(*) FROM sso_sessions WHERE ended_at IS NULL AND tenant_id = 'beta'"); n != 1 {
		t.Errorf("%d sessions of the other tenant stay open", n)
	}
}

// A refresh token of offline_access outlives the sign-in. A session without it
// ends with the sign-in, at once and not only when the maintenance task runs.
func TestRefreshAfterTheSignInRanOut(t *testing.T) {
	for name, age := range map[string]string{
		"idle":             "UPDATE sso_sessions SET last_used_at = now() - interval '9 hours'",
		"longest lifetime": "UPDATE sso_sessions SET created_at = now() - interval '25 hours'",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			s, _ := f.signIn(t)
			offline, bound := f.clientSession(t, s.ID), f.signInSession(t, s.ID)
			next, err := f.sessions.Refresh(ctx, "acme", issuerURL, f.client, bound.Refresh)
			if err != nil {
				t.Fatalf("while the sign-in lives: %v", err)
			}
			f.exec(t, age)

			if f.refreshWorks(t, next.Refresh) {
				t.Error("a session without offline_access outlived the sign-in")
			}
			first, err := f.sessions.Refresh(ctx, "acme", issuerURL, f.client, offline.Refresh)
			if err != nil {
				t.Fatalf("offline_access before maintenance: %v", err)
			}
			if err := sso.Purge(ctx, f.pool); err != nil {
				t.Fatal(err)
			}
			if !f.refreshWorks(t, first.Refresh) {
				t.Error("maintenance ended an offline_access session")
			}
			if n := f.count(t, "SELECT count(*) FROM sessions WHERE ended_at IS NOT NULL AND scopes = '{openid}'"); n != 1 {
				t.Errorf("%d sessions without offline_access ended, want 1", n)
			}
		})
	}
}

// Its own lifetimes still limit a session of offline_access.
func TestOfflineAccessKeepsRefreshLifetimes(t *testing.T) {
	for name, age := range map[string]string{
		"idle":             "UPDATE refresh_tokens SET created_at = now() - interval '15 days'",
		"longest lifetime": "UPDATE sessions SET created_at = now() - interval '91 days'",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			s, _ := f.signIn(t)
			tokens := f.clientSession(t, s.ID)
			f.exec(t, age)
			if f.refreshWorks(t, tokens.Refresh) {
				t.Error("the refresh token works")
			}
		})
	}
}

// Signing out and changes of the user end offline_access sessions too, also
// after the sign-in ran out and maintenance ran.
func TestEndAfterTheSignInRanOut(t *testing.T) {
	ends := map[string]func(f fixture, id pgtype.UUID) error{
		"sign-out": func(f fixture, id pgtype.UUID) error { return f.sso.End(ctx, "acme", id) },
		"password set": func(f fixture, _ pgtype.UUID) error {
			return directory.SetPassword(ctx, f.pool, "acme", f.user.ID, "another long password")
		},
		"suspended": func(f fixture, _ pgtype.UUID) error {
			return directory.SetState(ctx, f.pool, "acme", f.user.ID, "suspended")
		},
		"every session": func(f fixture, _ pgtype.UUID) error {
			return directory.EndUserSessions(ctx, f.pool, "acme", f.user.ID)
		},
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			s, _ := f.signIn(t)
			tokens := f.clientSession(t, s.ID)
			f.exec(t, "UPDATE sso_sessions SET created_at = now() - interval '25 hours'")
			if err := sso.Purge(ctx, f.pool); err != nil {
				t.Fatal(err)
			}
			if err := end(f, s.ID); err != nil {
				t.Fatal(err)
			}
			if f.refreshWorks(t, tokens.Refresh) {
				t.Error("the refresh token works")
			}
		})
	}
}

func TestPurge(t *testing.T) {
	f := newFixture(t)
	idle, _ := f.signIn(t)
	long, _ := f.signIn(t)
	live, liveRequest := f.signIn(t)
	ended, _ := f.signIn(t)
	idleTokens, longTokens := f.signInSession(t, idle.ID), f.signInSession(t, long.ID)
	liveTokens := f.signInSession(t, live.ID)
	f.clientSession(t, ended.ID)
	offline := f.clientSession(t, long.ID)
	if err := f.sso.End(ctx, "acme", ended.ID); err != nil {
		t.Fatal(err)
	}
	f.exec(t, "UPDATE sso_sessions SET last_used_at = now() - interval '9 hours' WHERE id = $1", idle.ID)
	f.exec(t, "UPDATE sso_sessions SET created_at = now() - interval '25 hours' WHERE id = $1", long.ID)

	if err := sso.Purge(ctx, f.pool); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, "SELECT count(*) FROM sso_sessions WHERE ended_at IS NULL"); n != 1 {
		t.Errorf("%d sessions stay open, want 1", n)
	}
	if f.refreshWorks(t, idleTokens.Refresh) || f.refreshWorks(t, longTokens.Refresh) {
		t.Error("the client sessions of an expired session were not ended")
	}
	if !f.refreshWorks(t, liveTokens.Refresh) {
		t.Error("a live session ended")
	}
	if _, err := f.find(liveRequest); err != nil {
		t.Error(err)
	}

	// Old ones go, their client sessions stay with no link. One that still has an
	// open client session stays, so that a sign-out can find it.
	f.exec(t, "UPDATE sso_sessions SET ended_at = now() - interval '31 days' WHERE ended_at IS NOT NULL")
	if err := sso.Purge(ctx, f.pool); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, "SELECT count(*) FROM sso_sessions"); n != 2 {
		t.Errorf("%d sessions left, want 2", n)
	}
	if n := f.count(t, "SELECT count(*) FROM sessions WHERE sso_session_id IS NULL"); n != 2 {
		t.Errorf("%d client sessions lost the link, want 2", n)
	}
	if !f.refreshWorks(t, offline.Refresh) {
		t.Error("the offline_access session ended")
	}
	if err := f.sso.End(ctx, "acme", long.ID); err != nil {
		t.Fatal(err)
	}
	if err := sso.Purge(ctx, f.pool); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, "SELECT count(*) FROM sso_sessions"); n != 1 {
		t.Errorf("%d sessions left, want 1", n)
	}
	if n := f.count(t, "SELECT count(*) FROM sessions"); n != 5 {
		t.Errorf("%d client sessions left, want 5", n)
	}
}

// The offline_access session that a new sign-in of the same user keeps is still
// reached by everything that ends sessions.
func TestEndAfterReplace(t *testing.T) {
	ends := map[string]func(f fixture, id pgtype.UUID) error{
		"sign-out": func(f fixture, id pgtype.UUID) error { return f.sso.End(ctx, "acme", id) },
		"password set": func(f fixture, _ pgtype.UUID) error {
			return directory.SetPassword(ctx, f.pool, "acme", f.user.ID, "another long password")
		},
		"suspended": func(f fixture, _ pgtype.UUID) error {
			return directory.SetState(ctx, f.pool, "acme", f.user.ID, "suspended")
		},
		"deleted": func(f fixture, _ pgtype.UUID) error {
			return directory.SetState(ctx, f.pool, "acme", f.user.ID, "deleted")
		},
		"every session": func(f fixture, _ pgtype.UUID) error {
			return directory.EndUserSessions(ctx, f.pool, "acme", f.user.ID)
		},
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			old, _ := f.signIn(t)
			tokens := f.clientSession(t, old.ID)
			next, _ := f.signIn(t)
			if err := f.sso.Replace(ctx, "acme", old.ID, next.ID); err != nil {
				t.Fatal(err)
			}
			if err := end(f, next.ID); err != nil {
				t.Fatal(err)
			}
			if f.refreshWorks(t, tokens.Refresh) {
				t.Error("the refresh token works")
			}
		})
	}
}

// The kept session belongs to the new sign-in: it is listed under it, and the
// maintenance task keeps it while it deletes the old one.
func TestReplaceMovesTheKeptSession(t *testing.T) {
	f := newFixture(t)
	old, _ := f.signIn(t)
	tokens := f.clientSession(t, old.ID)
	next, _ := f.signIn(t)
	if err := f.sso.Replace(ctx, "acme", old.ID, next.ID); err != nil {
		t.Fatal(err)
	}
	rows, err := dbgen.New(f.pool).ListUserSessions(ctx, dbgen.ListUserSessionsParams{
		TenantID: "acme", UserID: f.user.ID, After: pgtype.UUID{Valid: true}, MaxRows: 10})
	if err != nil {
		t.Fatal(err)
	}
	var clients int
	for _, r := range rows {
		if r.Kind == "client" && r.SsoSessionID == next.ID {
			clients++
		}
	}
	if len(rows) != 2 || clients != 1 {
		t.Errorf("listed %+v", rows)
	}
	f.exec(t, "UPDATE sso_sessions SET ended_at = now() - interval '31 days' WHERE ended_at IS NOT NULL")
	f.exec(t, "UPDATE sso_sessions SET created_at = now() - interval '25 hours' WHERE id = $1", next.ID)
	if err := sso.Purge(ctx, f.pool); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, "SELECT count(*) FROM sso_sessions"); n != 1 {
		t.Errorf("%d sign-ins left, want 1", n)
	}
	if !f.refreshWorks(t, tokens.Refresh) {
		t.Error("maintenance ended the kept session")
	}
}

// Nothing moves to a sign-in that has ended in the meantime.
func TestReplaceByAnEndedSession(t *testing.T) {
	f := newFixture(t)
	old, _ := f.signIn(t)
	f.clientSession(t, old.ID)
	next, _ := f.signIn(t)
	if err := f.sso.End(ctx, "acme", next.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.sso.Replace(ctx, "acme", old.ID, next.ID); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, "SELECT count(*) FROM sessions WHERE sso_session_id = $1", next.ID); n != 0 {
		t.Errorf("%d sessions moved to an ended sign-in", n)
	}
}

// Replace does all of it or nothing, so a failure leaves no session that the
// new sign-in cannot reach.
func TestReplaceIsAtomic(t *testing.T) {
	for _, table := range []string{"sso_sessions", "sessions"} {
		t.Run(table, func(t *testing.T) {
			f := newFixture(t)
			old, request := f.signIn(t)
			f.clientSession(t, old.ID)
			next, _ := f.signIn(t)
			f.exec(t, "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''refused''; END'")
			f.exec(t, "CREATE TRIGGER refuse BEFORE UPDATE ON "+table+" FOR EACH ROW EXECUTE FUNCTION refuse()")
			if err := f.sso.Replace(ctx, "acme", old.ID, next.ID); err == nil {
				t.Fatal("no error")
			}
			if _, err := f.find(request); err != nil {
				t.Errorf("the earlier sign-in ended: %v", err)
			}
		})
	}
}

func TestForgetClearsTheCookie(t *testing.T) {
	f := newFixture(t)
	rec := httptest.NewRecorder()
	f.sso.Forget(rec, "acme")
	c := rec.Result().Cookies()
	if len(c) != 1 || c[0].MaxAge >= 0 || c[0].Value != "" || c[0].Path != "/t/acme" || !c[0].Secure || !c[0].HttpOnly {
		t.Errorf("%+v", c)
	}
	if f.sso.Cookies().Name() != "__Secure-tugra_sso" {
		t.Error("cookie name")
	}
}

// A browser sign-in is watched once the session exists, and a session that is
// only read is not a sign-in.
func TestEstablishIsWatched(t *testing.T) {
	f := newFixture(t)
	f.exec(t, "UPDATE tenants SET suspicious_sign_in = 'notify' WHERE id = 'acme'")
	logger := slog.New(slog.DiscardHandler)
	f.sso.WatchSignIns(suspicious.New(suspicious.Options{Pool: f.pool, Audit: audit.NewRecorder(f.pool, logger), Logger: logger}))
	in := func(ip string) *http.Request {
		rec := httptest.NewRecorder()
		c := suspicious.WithClient(ctx, suspicious.ParseClient(ip, "Mozilla/5.0 (X11; Linux x86_64; rv:1) Firefox/1"))
		if _, err := f.sso.Establish(c, rec, "acme", f.user.ID); err != nil {
			t.Fatal(err)
		}
		return requestWith(t, rec)
	}
	in("203.0.113.5")
	r := in("203.0.113.9")
	if _, err := f.find(r); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, "SELECT count(*) FROM audit_events WHERE action = 'signin.unusual'"); n != 0 {
		t.Fatalf("%d events for a known network", n)
	}
	in("198.51.100.9")
	if n := f.count(t, "SELECT count(*) FROM audit_events WHERE action = 'signin.unusual'"); n != 1 {
		t.Errorf("%d events", n)
	}
	if n := f.count(t, "SELECT count(*) FROM sign_in_contexts"); n != 2 {
		t.Errorf("%d contexts", n)
	}
}
