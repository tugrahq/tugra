package login_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
)

const newPassword = "a brand new password"

func (f *fixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) homePage(t *testing.T, cookie *http.Cookie) response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.url+"/t/acme/account", nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	return send(t, req)
}

func (f *fixture) homePost(t *testing.T, cookie *http.Cookie, form url.Values, mods ...func(*http.Request)) response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.url+"/t/acme/account", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	for _, m := range mods {
		m(req)
	}
	return send(t, req)
}

// csrfOf returns the token of the forms of the page.
func csrfOf(t *testing.T, body string) string {
	t.Helper()
	return accountForm(t, body).Get("csrf")
}

func (f *fixture) change(t *testing.T, cookie *http.Cookie, current, next string, extra ...string) response {
	t.Helper()
	form := url.Values{"csrf": {csrfOf(t, f.homePage(t, cookie).body)}, "action": {"password"}, "password": {current}, "new_password": {next}}
	if len(extra) > 0 {
		form.Set("code", extra[0])
	}
	return f.homePost(t, cookie, form)
}

// openSSO counts the sign-ins in browsers that are open.
func (f *fixture) openSSO(t *testing.T) int {
	return f.count(t, `SELECT count(*) FROM sso_sessions WHERE ended_at IS NULL`)
}

func (f *fixture) canSignIn(t *testing.T, secret string) bool {
	t.Helper()
	_, err := directory.AuthenticateUser(context.Background(), f.pool, "acme", "ada", secret, func(string) (bool, error) { return true, nil })
	return err == nil
}

func TestHomePageNeedsASession(t *testing.T) {
	f := newFixture(t)
	for name, cookie := range map[string]*http.Cookie{"no cookie": nil, "unknown session": {Name: "__Secure-tugra_sso", Value: strings.Repeat("A", 43)}} {
		res := f.homePage(t, cookie)
		if res.StatusCode != http.StatusUnauthorized || strings.Contains(res.body, "<form") {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
		post := f.homePost(t, cookie, url.Values{"action": {"password"}, "password": {password}, "new_password": {newPassword}, "csrf": {"x"}})
		if post.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: post %d", name, post.StatusCode)
		}
	}
	if !f.canSignIn(t, password) {
		t.Error("the password changed")
	}
}

func TestHomePageShowsThreePlainSections(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "optional")
	cookie := f.browser(t)
	other := f.browser(t)
	_ = other
	res := f.homePage(t, cookie)
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("%d %v", res.StatusCode, res.Header)
	}
	for _, want := range []string{
		"<h1>Your account</h1>", "<h2>Password</h2>", "<h2>Two-factor sign-in</h2>", "<h2>Sessions</h2>",
		`name="password"`, `autocomplete="current-password"`, `name="new_password"`, `autocomplete="new-password"`,
		`href="account/mfa"`, "This browser", "Sign out everywhere else",
	} {
		if !strings.Contains(res.body, want) {
			t.Errorf("no %q:\n%s", want, res.body)
		}
	}
	// One other sign-in has a button of its own, this one has none.
	if n := strings.Count(res.body, `name="end"`); n != 1 {
		t.Errorf("%d sign-out buttons", n)
	}
	if strings.Contains(strings.ToLower(res.body), "<script") || strings.Contains(res.body, "javascript:") || regexp.MustCompile(`\son\w+=`).MatchString(res.body) {
		t.Error("the page has script")
	}
	// No code field without a factor.
	if strings.Contains(res.body, `name="code"`) {
		t.Error("a code field without a factor")
	}
	f.withFactor(t)
	if res := f.homePage(t, cookie); !strings.Contains(res.body, `name="code"`) {
		t.Errorf("no code field with a factor:\n%s", res.body)
	}
}

func TestHomePageChangesThePasswordAndKeepsThisBrowser(t *testing.T) {
	f := newFixture(t)
	cookie, other := f.browser(t), f.browser(t)
	f.exec(t, `INSERT INTO clients (tenant_id, id, name, public, grants, management_api, audience, disabled) VALUES ('acme', 'backend', 'Backend', false, '{direct_sign_in}', false, '', false) ON CONFLICT DO NOTHING`)
	f.exec(t, `INSERT INTO sessions (tenant_id, user_id, client_id) VALUES ('acme', $1, 'backend')`, f.ada.ID)
	if f.openSSO(t) != 2 || f.count(t, `SELECT count(*) FROM sessions WHERE ended_at IS NULL`) != 1 {
		t.Fatal("setup")
	}

	res := f.change(t, cookie, password, newPassword)
	if res.StatusCode != http.StatusOK || !strings.Contains(res.body, "Your password is changed") || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	if strings.Contains(res.body, newPassword) || strings.Contains(res.body, password) {
		t.Error("the page repeats a password")
	}
	if f.canSignIn(t, password) || !f.canSignIn(t, newPassword) {
		t.Error("the password did not change")
	}
	// This browser stays, the other one and the session of the client end.
	if f.homePage(t, cookie).StatusCode != http.StatusOK || f.homePage(t, other).StatusCode != http.StatusUnauthorized {
		t.Error("the sessions are not as they should be")
	}
	if f.openSSO(t) != 1 || f.count(t, `SELECT count(*) FROM sessions WHERE ended_at IS NULL`) != 0 {
		t.Error("sessions are open")
	}
	if got := f.auditOf(t, "user.password_change", audit.Success); len(got) != 1 || got[0].Details["via"] != "account" ||
		got[0].Actor.ID != f.ada.Subject() || got[0].Target.ID != f.ada.Subject() {
		t.Errorf("audit %+v", got)
	}
	raw := f.logs.String()
	for _, secret := range []string{password, newPassword} {
		if strings.Contains(raw, secret) {
			t.Errorf("%q is in the log", secret)
		}
	}
}

func TestHomePagePasswordRules(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	// The rules of the direct API: a short password, and a missing one, are refused
	// and nothing ends.
	for name, next := range map[string]string{"short": "short", "none": ""} {
		if res := f.change(t, cookie, password, next); res.StatusCode != http.StatusBadRequest || !strings.Contains(res.body, `role="alert"`) {
			t.Errorf("%s: %d\n%s", name, res.StatusCode, res.body)
		}
	}
	if !f.canSignIn(t, password) || f.openSSO(t) != 1 {
		t.Error("a refused change changed something")
	}
	// A wrong current password counts against the limit of the account.
	for i := range 5 {
		if res := f.change(t, cookie, "wrong password here", newPassword); res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.body, "password is not right") {
			t.Fatalf("attempt %d: %d", i, res.StatusCode)
		}
	}
	res := f.change(t, cookie, password, newPassword)
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" || !f.canSignIn(t, password) {
		t.Errorf("after wrong passwords: %d", res.StatusCode)
	}
	if got := f.auditOf(t, "user.password_change", audit.Failure); len(got) < 6 || got[len(got)-1].Details["reason"] != "rate_limited" || got[0].Details["reason"] != "invalid_credentials" && got[0].Details["reason"] != "invalid_request" {
		t.Errorf("audit %+v", got)
	}
}

func TestHomePageAsksTheSecondFactorForAPasswordChange(t *testing.T) {
	f := newFixture(t)
	secret := f.withFactor(t)
	cookie := f.browser(t)
	// In this order: the audit rows below are checked in it, and a map would
	// iterate in a random one.
	for _, c := range []struct{ name, code string }{{"no code", ""}, {"wrong code", "000000"}} {
		if res := f.change(t, cookie, password, newPassword, c.code); res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d", c.name, res.StatusCode)
		}
	}
	if !f.canSignIn(t, password) {
		t.Fatal("the password changed without a code")
	}
	if got := f.auditOf(t, "user.password_change", audit.Failure); len(got) != 2 || got[0].Details["reason"] != "mfa_required" || got[1].Details["reason"] != "invalid_code" {
		t.Errorf("audit %+v", got)
	}
	if res := f.change(t, cookie, password, newPassword, totpCode(t, secret, 1)); res.StatusCode != http.StatusOK || f.canSignIn(t, password) {
		t.Errorf("with the code: %d", res.StatusCode)
	}
	// The factor stays.
	if ok, _ := f.factors.Confirmed(context.Background(), "acme", f.ada.ID); !ok {
		t.Error("the factor is gone")
	}
}

func TestHomePageEndsSessions(t *testing.T) {
	f := newFixture(t)
	cookie, other := f.browser(t), f.browser(t)
	// A session of the direct API of ada, and one of somebody else.
	f.exec(t, `INSERT INTO clients (tenant_id, id, name, public, grants, management_api, audience, disabled) VALUES ('acme', 'backend', 'Backend', false, '{direct_sign_in}', false, '', false) ON CONFLICT DO NOTHING`)
	f.exec(t, `INSERT INTO sessions (tenant_id, user_id, client_id) VALUES ('acme', $1, 'backend')`, f.ada.ID)
	grace, err := directory.CreateUser(context.Background(), f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "grace@acme.com", Username: "grace"}, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	graceSSO, err := f.sso.Establish(context.Background(), w, "acme", grace.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO sessions (tenant_id, user_id, client_id) VALUES ('acme', $1, 'backend')`, grace.ID)
	var graceClient string
	if err := f.pool.QueryRow(context.Background(), `SELECT id::text FROM sessions WHERE user_id = $1`, grace.ID).Scan(&graceClient); err != nil {
		t.Fatal(err)
	}

	page := f.homePage(t, cookie)
	ids := regexp.MustCompile(`name="end" value="([0-9a-f-]+)"`).FindAllStringSubmatch(page.body, -1)
	if len(ids) != 2 || !strings.Contains(page.body, "Application backend") {
		t.Fatalf("%d buttons:\n%s", len(ids), page.body)
	}
	end := func(id, secret string) response {
		return f.homePost(t, cookie, url.Values{"csrf": {csrfOf(t, f.homePage(t, cookie).body)}, "end": {id}, "password": {secret}})
	}

	// A wrong password ends nothing.
	if res := end(ids[0][1], "wrong password here"); res.StatusCode != http.StatusUnauthorized || f.openSSO(t) != 3 {
		t.Errorf("wrong password: %d", res.StatusCode)
	}
	// Other people's sessions, and this one, cannot be ended.
	for name, id := range map[string]string{"sso session of another user": directory.UUIDString(graceSSO.ID), "client session of another user": graceClient, "unknown": "00000000-0000-0000-0000-000000000000", "not an id": "x"} {
		res := end(id, password)
		if res.StatusCode != http.StatusNotFound && res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	if f.openSSO(t) != 3 || f.count(t, `SELECT count(*) FROM sessions WHERE ended_at IS NULL`) != 2 {
		t.Fatal("a session of somebody else ended")
	}
	if res := end(directory.UUIDString(sessionOf(t, f, cookie)), password); res.StatusCode != http.StatusNotFound || f.homePage(t, cookie).StatusCode != http.StatusOK {
		t.Errorf("this browser: %d", res.StatusCode)
	}

	// Ending one session of ada.
	for _, id := range ids {
		if res := end(id[1], password); res.StatusCode != http.StatusOK || !strings.Contains(res.body, "is signed out") {
			t.Fatalf("end: %d\n%s", res.StatusCode, res.body)
		}
	}
	if f.homePage(t, other).StatusCode != http.StatusUnauthorized || f.homePage(t, cookie).StatusCode != http.StatusOK {
		t.Error("the wrong browser was signed out")
	}
	if got := f.auditOf(t, "session.end", audit.Success); len(got) != 2 || got[0].Details["via"] != "account" || got[0].Actor.ID != f.ada.Subject() {
		t.Errorf("audit %+v", got)
	}
}

// sessionOf returns the id of the sign-in in the browser that the cookie is for.
func sessionOf(t *testing.T, f *fixture, cookie *http.Cookie) pgtype.UUID {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(cookie)
	s, err := f.sso.FromRequest(context.Background(), r, "acme")
	if err != nil {
		t.Fatal(err)
	}
	return s.ID
}

func TestHomePageEndsEverySessionButThisOne(t *testing.T) {
	f := newFixture(t)
	cookie, other, third := f.browser(t), f.browser(t), f.browser(t)
	f.exec(t, `INSERT INTO clients (tenant_id, id, name, public, grants, management_api, audience, disabled) VALUES ('acme', 'backend', 'Backend', false, '{direct_sign_in}', false, '', false) ON CONFLICT DO NOTHING`)
	f.exec(t, `INSERT INTO sessions (tenant_id, user_id, client_id) VALUES ('acme', $1, 'backend')`, f.ada.ID)
	grace, err := directory.CreateUser(context.Background(), f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "grace@acme.com", Username: "grace"}, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.sso.Establish(context.Background(), httptest.NewRecorder(), "acme", grace.ID); err != nil {
		t.Fatal(err)
	}

	form := func(secret string) url.Values {
		return url.Values{"csrf": {csrfOf(t, f.homePage(t, cookie).body)}, "action": {"others"}, "password": {secret}}
	}
	if res := f.homePost(t, cookie, form("wrong password here")); res.StatusCode != http.StatusUnauthorized || f.openSSO(t) != 4 {
		t.Fatalf("wrong password: %d", res.StatusCode)
	}
	res := f.homePost(t, cookie, form(password))
	if res.StatusCode != http.StatusOK || !strings.Contains(res.body, "signed out everywhere else") {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	if f.homePage(t, cookie).StatusCode != http.StatusOK || f.homePage(t, other).StatusCode != http.StatusUnauthorized || f.homePage(t, third).StatusCode != http.StatusUnauthorized {
		t.Error("the wrong browsers are signed out")
	}
	// grace keeps hers.
	if f.openSSO(t) != 2 || f.count(t, `SELECT count(*) FROM sessions WHERE user_id = $1 AND ended_at IS NULL`, f.ada.ID) != 0 {
		t.Errorf("%d sign-ins are open", f.openSSO(t))
	}
	if got := f.auditOf(t, "session.end", audit.Success); len(got) != 1 || got[0].Details["via"] != "account" || got[0].Target.Type != "user" || got[0].Target.ID != f.ada.Subject() {
		t.Errorf("audit %+v", got)
	}
}

func TestHomeFormsAreChecked(t *testing.T) {
	f := newFixture(t)
	cookie, other := f.browser(t), f.browser(t)
	token := csrfOf(t, f.homePage(t, cookie).body)
	form := func() url.Values {
		return url.Values{"csrf": {token}, "action": {"password"}, "password": {password}, "new_password": {newPassword}}
	}
	for name, check := range map[string]func() response{
		"no token": func() response {
			v := form()
			v.Del("csrf")
			return f.homePost(t, cookie, v)
		},
		"token of another session": func() response { return f.homePost(t, other, form()) },
		"another origin": func() response {
			return f.homePost(t, cookie, form(), func(r *http.Request) {
				r.Header.Set("Origin", "https://evil.example.com")
				r.Header.Del("Sec-Fetch-Site")
			})
		},
		"cross-site": func() response {
			return f.homePost(t, cookie, form(), func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") })
		},
		"no origin": func() response {
			return f.homePost(t, cookie, form(), func(r *http.Request) { r.Header.Del("Origin"); r.Header.Del("Sec-Fetch-Site") })
		},
		"unknown action": func() response {
			v := form()
			v.Set("action", "delete")
			return f.homePost(t, cookie, v)
		},
		"sign out of the others, also without token": func() response {
			return f.homePost(t, cookie, url.Values{"action": {"others"}, "password": {password}})
		},
	} {
		if res := check(); res.StatusCode != http.StatusForbidden && res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	if !f.canSignIn(t, password) || f.openSSO(t) != 2 {
		t.Error("a refused form changed something")
	}
}

func TestHomePageCanBeSwitchedOff(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	token := csrfOf(t, f.homePage(t, cookie).body)
	f.exec(t, `UPDATE tenants SET account_page = 'off' WHERE id = 'acme'`)
	if res := f.homePage(t, cookie); res.StatusCode != http.StatusNotFound || strings.Contains(res.body, "<form") {
		t.Errorf("page: %d", res.StatusCode)
	}
	res := f.homePost(t, cookie, url.Values{"csrf": {token}, "action": {"password"}, "password": {password}, "new_password": {newPassword}})
	if res.StatusCode != http.StatusNotFound || !f.canSignIn(t, password) {
		t.Errorf("post: %d", res.StatusCode)
	}
	// The page of the second factor is a page of its own.
	f.policy(t, "optional")
	if res := f.accountPage(t, cookie); res.StatusCode != http.StatusOK {
		t.Errorf("mfa page: %d", res.StatusCode)
	}
}

func TestHomePageRevokesAConsent(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	if page := f.homePage(t, cookie); strings.Contains(page.body, "Applications with access") {
		t.Fatal("the section shows without a consent")
	}
	f.exec(t, `INSERT INTO clients (tenant_id, id, name, public, grants, management_api, audience, disabled, require_consent) VALUES ('acme', 'third', 'Third <Party>', false, '{authorization_code}', false, '', false, true)`)
	f.exec(t, `INSERT INTO sessions (tenant_id, user_id, client_id) VALUES ('acme', $1, 'third')`, f.ada.ID)
	if err := directory.GrantConsent(context.Background(), f.pool, "acme", f.ada.ID, "third", []string{"openid", "email"}); err != nil {
		t.Fatal(err)
	}
	page := f.homePage(t, cookie)
	if !strings.Contains(page.body, "Third &lt;Party&gt;") || !strings.Contains(page.body, "See your email address") {
		t.Fatalf("%s", page.body)
	}
	revoke := func(client, secret string) response {
		return f.homePost(t, cookie, url.Values{"csrf": {csrfOf(t, f.homePage(t, cookie).body)}, "revoke_consent": {client}, "password": {secret}})
	}
	if res := revoke("third", "wrong password here"); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong password: %d", res.StatusCode)
	}
	if res := revoke("nothing", password); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown: %d", res.StatusCode)
	}
	if f.count(t, `SELECT count(*) FROM consents`) != 1 {
		t.Fatal("the consent is gone")
	}
	if res := revoke("third", password); res.StatusCode != http.StatusOK || !strings.Contains(res.body, "access of the application is removed") {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	if f.count(t, `SELECT count(*) FROM consents`) != 0 || f.count(t, `SELECT count(*) FROM sessions WHERE ended_at IS NULL`) != 0 {
		t.Error("the consent or the session stays")
	}
	if got := f.auditOf(t, "consent.revoke", audit.Success); len(got) != 1 || got[0].Target.ID != "third" || got[0].Details["via"] != "account" {
		t.Errorf("audit %+v", got)
	}
}

func TestHomePageWithoutTheConsentStore(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	f.exec(t, `INSERT INTO clients (tenant_id, id, name, public, grants, management_api, audience, disabled, require_consent) VALUES ('acme', 'unnamed', '', false, '{authorization_code}', false, '', false, true)`)
	if err := directory.GrantConsent(context.Background(), f.pool, "acme", f.ada.ID, "unnamed", []string{"openid"}); err != nil {
		t.Fatal(err)
	}
	page := f.homePage(t, cookie)
	if !strings.Contains(page.body, "unnamed") {
		t.Errorf("an application without a name shows its id:\n%s", page.body)
	}
	csrf := csrfOf(t, page.body)
	f.exec(t, `ALTER TABLE consents RENAME TO consents_gone`)
	if res := f.homePage(t, cookie); res.StatusCode != http.StatusInternalServerError {
		t.Errorf("page: %d", res.StatusCode)
	}
	res := f.homePost(t, cookie, url.Values{"csrf": {csrf}, "revoke_consent": {"unnamed"}, "password": {password}})
	if res.StatusCode != http.StatusInternalServerError {
		t.Errorf("revoke: %d", res.StatusCode)
	}
}
