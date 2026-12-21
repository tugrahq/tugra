package api_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/sso"
)

// signedIn is a user with a session of the direct API, a browser sign-in and a
// client session that belongs to the sign-in.
type signedIn struct {
	f                      fixture
	tenant                 string
	user                   directory.User
	client                 directory.Client
	sessions               *session.Service
	sso                    *sso.Service
	cookie                 *http.Cookie
	ssoID, linkedID        string
	direct, linked, access string // the refresh tokens of the two client sessions and an access token
	directID               string
}

func signIn(t *testing.T, f fixture, tenant, email string) signedIn {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	box, err := encrypt.New(make([]byte, 32))
	must(err)
	browser, err := sso.NewService(f.pool, publicURL)
	must(err)
	s := signedIn{f: f, tenant: tenant, sessions: session.NewService(f.pool, box, f.issuer), sso: browser}
	s.user, err = directory.CreateUser(ctx, f.pool, tenant, directory.NewUser{Profile: directory.Profile{Email: email}, Password: "correct horse battery"})
	must(err)
	err = directory.CreateClient(ctx, f.pool, tenant, directory.Client{
		ID: "web", Grants: []string{directory.GrantAuthorizationCode, directory.GrantRefreshToken, directory.GrantDirectSignIn},
		RedirectURIs: []string{"https://web.example.com/cb"}, Scopes: []string{directory.ScopeOpenID, session.OfflineAccess},
	})
	if !errors.Is(err, directory.ErrExists) {
		must(err)
	}
	s.client, err = directory.GetClient(ctx, f.pool, tenant, "web")
	must(err)
	issuer := publicURL + "/t/" + tenant
	direct, err := s.sessions.Start(ctx, tenant, issuer, s.user, s.client, "web")
	must(err)
	w := httptest.NewRecorder()
	established, err := browser.Establish(ctx, w, tenant, s.user.ID)
	must(err)
	s.cookie = w.Result().Cookies()[0]
	linked, sid, err := s.sessions.StartInSSO(ctx, tenant, issuer, s.user, s.client, "web", established.ID, []string{directory.ScopeOpenID, session.OfflineAccess}, session.Login{AuthTime: established.AuthTime})
	must(err)
	s.direct, s.linked, s.access = direct.Refresh, linked.Refresh, linked.Access
	s.ssoID, s.linkedID = directory.UUIDString(established.ID), directory.UUIDString(sid)
	must(f.pool.QueryRow(ctx, "SELECT id::text FROM sessions WHERE tenant_id = $1 AND user_id = $2 AND sso_session_id IS NULL", tenant, s.user.ID).Scan(&s.directID))
	return s
}

func (s signedIn) path() string {
	return "/tenants/" + s.tenant + "/users/" + s.user.Subject() + "/sessions"
}

// refreshes reports whether the refresh token still works, and keeps the new one.
func (s signedIn) refreshes(t *testing.T, token *string) bool {
	t.Helper()
	next, err := s.sessions.Refresh(ctx, s.tenant, publicURL+"/t/"+s.tenant, s.client, *token)
	if errors.Is(err, session.ErrInvalidGrant) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	*token = next.Refresh
	return true
}

func (s signedIn) browserSignedIn(t *testing.T) bool {
	t.Helper()
	r := httptest.NewRequest("GET", "/t/"+s.tenant+"/", nil)
	r.AddCookie(s.cookie)
	_, err := s.sso.FromRequest(ctx, r, s.tenant)
	if errors.Is(err, sso.ErrNoSession) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	return true
}

func ids(r reply) []string {
	out := []string{}
	for _, item := range items(r) {
		out = append(out, item["id"].(string))
	}
	slices.Sort(out)
	return out
}

func sorted(s ...string) []string { slices.Sort(s); return s }

func TestListUserSessions(t *testing.T) {
	f := newFixture(t)
	s := signIn(t, f, "acme", "ada@acme.com")
	other := signIn(t, f, "acme", "bob@acme.com")

	r := f.expect(t, 200, f.readonly, "GET", s.path(), nil)
	if got, want := ids(r), sorted(s.directID, s.ssoID, s.linkedID); !slices.Equal(got, want) {
		t.Fatalf("sessions %v, want %v", got, want)
	}
	if r.header.Get("Cache-Control") != "no-store" {
		t.Error("the list can be cached")
	}
	for _, secret := range []string{s.direct, s.linked, s.access, s.cookie.Value, other.directID, other.ssoID} {
		if strings.Contains(r.raw, secret) {
			t.Errorf("the response holds %q", secret)
		}
	}
	for _, item := range items(r) {
		want := []string{"auth_time", "created_at", "expires_at", "id", "last_used_at", "type"}
		switch item["id"] {
		case s.ssoID:
			if item["type"] != "sso" {
				t.Errorf("sso %v", item)
			}
		case s.directID:
			want = append(want, "client_id")
			if item["type"] != "client" || item["client_id"] != "web" {
				t.Errorf("direct %v", item)
			}
		case s.linkedID:
			want = append(want, "client_id", "sso_session_id")
			if item["type"] != "client" || item["sso_session_id"] != s.ssoID {
				t.Errorf("linked %v", item)
			}
		}
		var keys []string
		for k := range item {
			keys = append(keys, k)
		}
		if got := sorted(keys...); !slices.Equal(got, sorted(want...)) {
			t.Errorf("fields %v, want %v", got, want)
		}
		for _, k := range []string{"auth_time", "created_at", "expires_at", "last_used_at"} {
			if _, err := time.Parse(time.RFC3339, item[k].(string)); err != nil {
				t.Errorf("%s: %v", k, err)
			}
		}
		if item["expires_at"].(string) <= item["created_at"].(string) {
			t.Errorf("expiry %v", item)
		}
	}

	// Pages.
	var paged []string
	after := ""
	for range 3 {
		page := f.expect(t, 200, f.root, "GET", s.path()+"?limit=1&after="+after, nil)
		paged = append(paged, ids(page)...)
		after, _ = page.body["next"].(string)
	}
	if after != "" || !slices.Equal(sorted(paged...), ids(r)) {
		t.Errorf("pages %v, next %q", paged, after)
	}
	f.expectError(t, 400, "invalid_request", f.root, "GET", s.path()+"?after=x", nil)

	// What can no longer be used is not listed.
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE refresh_tokens SET created_at = now() - interval '15 days' WHERE session_id = $1", s.directID)
	exec("UPDATE sessions SET created_at = now() - interval '15 days' WHERE id = $1", s.directID)
	if got, want := ids(f.expect(t, 200, f.root, "GET", s.path(), nil)), sorted(s.ssoID, s.linkedID); !slices.Equal(got, want) {
		t.Errorf("after the idle timeout %v, want %v", got, want)
	}
	// The session of offline_access outlives the sign-in, also after the
	// maintenance task has ended that, and its expiry ignores it.
	exec("UPDATE sso_sessions SET last_used_at = now() - interval '9 hours' WHERE id = $1", s.ssoID)
	offlineOnly := func() {
		t.Helper()
		reply := f.expect(t, 200, f.root, "GET", s.path(), nil)
		if got, want := ids(reply), []string{s.linkedID}; !slices.Equal(got, want) {
			t.Fatalf("after the sign-in ran out %v, want %v", got, want)
		}
		expires, err := time.Parse(time.RFC3339, items(reply)[0]["expires_at"].(string))
		if err != nil || time.Until(expires) < 13*24*time.Hour {
			t.Errorf("expiry %v %v", expires, err)
		}
	}
	offlineOnly()
	if err := sso.Purge(ctx, f.pool); err != nil {
		t.Fatal(err)
	}
	offlineOnly()

	// Without offline_access the session is gone with the sign-in.
	exec("UPDATE sso_sessions SET ended_at = NULL WHERE id = $1", s.ssoID)
	exec("UPDATE sessions SET scopes = '{openid}' WHERE id = $1", s.linkedID)
	if got := ids(f.expect(t, 200, f.root, "GET", s.path(), nil)); len(got) != 0 {
		t.Errorf("a session without offline_access is listed: %v", got)
	}
}

func TestEndOneSession(t *testing.T) {
	f := newFixture(t)
	s := signIn(t, f, "acme", "ada@acme.com")

	f.expect(t, 204, f.root, "DELETE", s.path()+"/"+s.directID, nil)
	if s.refreshes(t, &s.direct) {
		t.Error("the ended session can be refreshed")
	}
	if !s.refreshes(t, &s.linked) || !s.browserSignedIn(t) {
		t.Error("another session ended")
	}
	f.expectError(t, 404, "not_found", f.root, "DELETE", s.path()+"/"+s.directID, nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", s.path()+"/nonsense", nil)

	// The single sign-on session takes its client sessions with it.
	f.expect(t, 204, f.root, "DELETE", s.path()+"/"+s.ssoID, nil)
	if s.refreshes(t, &s.linked) || s.browserSignedIn(t) {
		t.Error("the sign-in did not end")
	}
	if got := ids(f.expect(t, 200, f.root, "GET", s.path(), nil)); len(got) != 0 {
		t.Errorf("left %v", got)
	}

	var got []string
	for _, e := range f.events(t, "acme") {
		if e.Action == "session.end" {
			got = append(got, e.Outcome+" "+e.Target.Type+" "+e.Target.ID)
			if e.Actor.ID != "root" || e.Details["via"] != "management" || e.Details["user"] != s.user.Subject() {
				t.Errorf("%+v", e)
			}
		}
	}
	if want := []string{"success session " + s.directID, "success sso_session " + s.ssoID}; !slices.Equal(got, want) {
		t.Errorf("events %v, want %v", got, want)
	}
}

func TestEndAllSessions(t *testing.T) {
	f := newFixture(t)
	s := signIn(t, f, "acme", "ada@acme.com")
	other := signIn(t, f, "acme", "bob@acme.com")

	f.expect(t, 204, f.system, "DELETE", s.path(), nil)
	if s.refreshes(t, &s.direct) || s.refreshes(t, &s.linked) || s.browserSignedIn(t) {
		t.Error("a session is left")
	}
	if !other.refreshes(t, &other.direct) || !other.refreshes(t, &other.linked) || !other.browserSignedIn(t) {
		t.Error("a session of another user ended")
	}
	f.expect(t, 204, f.root, "DELETE", s.path(), nil) // nothing left is not an error
	events := f.events(t, "acme")
	if e := events[len(events)-1]; e.Action != "session.end" || e.Target.Type != "user" || e.Target.ID != s.user.Subject() || e.Details["via"] != "management" {
		t.Errorf("%+v", e)
	}
}

func TestSessionAccessRules(t *testing.T) {
	f := newFixture(t)
	s := signIn(t, f, "acme", "ada@acme.com")
	other := signIn(t, f, "acme", "bob@acme.com")
	abroad := signIn(t, f, "globex", "eve@globex.com")

	// Another user's session and another tenant's are not found.
	f.expectError(t, 404, "not_found", f.root, "DELETE", s.path()+"/"+other.directID, nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", s.path()+"/"+other.ssoID, nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", s.path()+"/"+abroad.ssoID, nil)
	acmeUserInGlobex := "/tenants/globex/users/" + s.user.Subject() + "/sessions"
	for _, method := range []string{"GET", "DELETE"} {
		f.expectError(t, 404, "not_found", f.globex, method, acmeUserInGlobex, nil)
		f.expectError(t, 401, "invalid_token", f.globex, method, s.path(), nil)
		f.expectError(t, 401, "invalid_token", "", method, s.path(), nil)
	}
	f.expectError(t, 404, "not_found", f.globex, "DELETE", acmeUserInGlobex+"/"+s.directID, nil)

	// Ending needs tugra:users:write.
	f.expectError(t, 403, "insufficient_permission", f.readonly, "DELETE", s.path(), nil)
	f.expectError(t, 403, "insufficient_permission", f.readonly, "DELETE", s.path()+"/"+s.directID, nil)

	// A user who holds more than the caller is protected.
	if err := directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "boss", Permissions: []string{"tugra:settings:write"}}); err != nil {
		t.Fatal(err)
	}
	if err := directory.AssignRole(ctx, f.pool, "acme", s.user.ID, "boss"); err != nil {
		t.Fatal(err)
	}
	f.expectError(t, 403, "escalation", f.limited, "DELETE", s.path(), nil)
	f.expectError(t, 403, "escalation", f.limited, "DELETE", s.path()+"/"+s.ssoID, nil)
	f.expect(t, 200, f.limited, "GET", s.path(), nil)
	if !s.refreshes(t, &s.direct) || !s.refreshes(t, &s.linked) || !s.browserSignedIn(t) || !other.browserSignedIn(t) || !abroad.browserSignedIn(t) {
		t.Error("a refused request ended a session")
	}
	events := f.events(t, "acme")
	if e := events[len(events)-1]; e.Action != "session.end" || e.Outcome != "denied" || e.Actor.ID != "limited" {
		t.Errorf("%+v", e)
	}

	// A deleted user does not exist.
	if err := directory.SetState(ctx, f.pool, "acme", other.user.ID, "deleted"); err != nil {
		t.Fatal(err)
	}
	f.expectError(t, 404, "not_found", f.root, "GET", other.path(), nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", "/tenants/acme/users/"+pgtype.UUID{Valid: true}.String()+"/sessions", nil)
}
