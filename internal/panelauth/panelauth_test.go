package panelauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/api"
	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/enrolcode/enrolcodetest"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/management"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/panelauth"
	"github.com/tugrahq/tugra/internal/panelsession"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/totp"
	"github.com/tugrahq/tugra/internal/totp/totptest"
)

const (
	publicURL = "https://id.example.com"
	password  = "correct horse battery"
)

var ctx = context.Background()

type fixture struct {
	pool     *pgxpool.Pool
	url      string
	sessions *panelsession.Service
	users    map[string]directory.User
	keys     *keys.Store
	kit      *enrolcodetest.Kit
	passkeys *passkey.Store
	factors  *totp.Store
}

// newFixture serves the panel with two tenants and these users: root, an
// administrator of the system realm; ann (acme) who manages users and roles;
// bob (acme) who only has application permissions; gus (globex) who manages
// users there.
func newFixture(t *testing.T) fixture {
	t.Helper()
	discard := slog.New(slog.DiscardHandler)
	pool, err := db.Open(ctx, dbtest.New(t), discard)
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
	for _, tenant := range []string{"acme", "globex"} {
		must(directory.CreateTenant(ctx, pool, tenant, tenant))
	}
	f := fixture{pool: pool, users: map[string]directory.User{}}
	user := func(realm, login string, roles ...directory.Role) {
		t.Helper()
		u, err := directory.CreateUser(ctx, pool, realm, directory.NewUser{Profile: directory.Profile{Email: login + "@" + realm + ".example", Name: strings.ToUpper(login)}, Password: password})
		must(err)
		f.users[login] = u
		for _, r := range roles {
			if err := directory.CreateRole(ctx, pool, realm, r); err != nil && !strings.Contains(err.Error(), "exists") {
				t.Fatal(err)
			}
			must(directory.AssignRole(ctx, pool, realm, u.ID, r.ID))
		}
	}
	user(directory.SystemTenant, "root")
	user("acme", "ann", directory.Role{ID: "users-admin", Permissions: []string{"tugra:users:read", "tugra:users:write", "tugra:roles:read"}})
	user("acme", "bob", directory.Role{ID: "app-user", Permissions: nil})
	user("globex", "gus", directory.Role{ID: "users-admin", Permissions: []string{"tugra:users:read", "tugra:users:write"}})

	box, err := encrypt.New(make([]byte, 32))
	must(err)
	limiter := ratelimit.New(pool, box.Derive("ratelimit"))
	recorder := audit.NewRecorder(pool, discard)
	recorder.Limiter = limiter
	factors := totp.NewStore(pool, box, limiter, discard).WithClock(totptest.Now).WithRecoveryAudit(recorder)
	f.sessions, err = panelsession.NewService(panelsession.Options{Pool: pool, PublicURL: publicURL, CSRFKeys: box.DeriveAll("panel-csrf"), Audit: recorder, Logger: discard})
	must(err)
	f.keys = keys.NewStore(pool, box)
	managers := management.NewAuthenticator(pool, f.keys, discard)
	managers.AcceptPanelSessions(f.sessions)
	f.kit = enrolcodetest.New(t, pool, box, limiter, discard)
	f.factors = factors
	f.passkeys, err = passkey.NewStore(pool, publicURL)
	must(err)
	endpoint := panelauth.New(panelauth.Options{
		Pool: pool, Sessions: f.sessions, Authenticator: signin.NewAuthenticator(pool, limiter, discard), Factors: factors, Passkeys: f.passkeys,
		Challenges: onetime.New(pool), Enrol: f.kit.Service, Audit: recorder, Limiter: limiter, ClientIP: clientip.New(nil), Logger: discard,
	})
	srv := httptest.NewServer(server.Handler(server.Options{
		Ready: pool.Ping, PublicURL: publicURL, PublicKeys: f.keys.Public, PanelAPI: endpoint.Handler(),
		API: api.New(pool, managers, f.keys, api.Mail{Store: mail.NewStore(pool, box), Limiter: limiter}, factors, publicURL, recorder, discard).Handler(),
	}, discard))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

// reply is an answer.
type reply struct {
	status  int
	header  http.Header
	body    map[string]any
	raw     string
	cookies []*http.Cookie
}

// call is a request of the page of the panel unless it changes the headers.
type call struct {
	method, path string
	body         any
	cookie       string
	csrf         string
	// headers replace the ones of a page; an empty value removes one.
	headers map[string]string
}

func (f fixture) do(t *testing.T, c call) reply {
	t.Helper()
	var body io.Reader
	if c.body != nil {
		raw, err := json.Marshal(c.body)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(c.method, f.url+c.path, body)
	if err != nil {
		t.Fatal(err)
	}
	if c.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// What a browser sends from a page of Tugra.
	req.Header.Set("Origin", publicURL)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if c.cookie != "" {
		req.Header.Set("Cookie", f.sessions.CookieName()+"="+c.cookie)
	}
	if c.csrf != "" {
		req.Header.Set(panelsession.CSRFHeader, c.csrf)
	}
	for k, v := range c.headers {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	out := reply{status: res.StatusCode, header: res.Header, raw: string(raw), cookies: res.Cookies()}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (f fixture) signIn(t *testing.T, realm, login, pass string) reply {
	t.Helper()
	body := map[string]any{"login": login, "password": pass}
	if realm != "" {
		body["realm"] = realm
	}
	return f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in", body: body})
}

// login signs in and returns the cookie value and the CSRF token.
func (f fixture) login(t *testing.T, realm, login string) (cookie, csrf string) {
	t.Helper()
	res := f.signIn(t, realm, login, password)
	if res.status != 200 || res.body["status"] != "authenticated" {
		t.Fatalf("sign-in of %s: %d %s", login, res.status, res.raw)
	}
	return cookieOf(t, f, res), res.body["csrf_token"].(string)
}

func cookieOf(t *testing.T, f fixture, res reply) string {
	t.Helper()
	for _, c := range res.cookies {
		if c.Name == f.sessions.CookieName() {
			return c.Value
		}
	}
	t.Fatalf("no session cookie in %v", res.header)
	return ""
}

func hasCookie(f fixture, res reply) bool {
	for _, c := range res.cookies {
		if c.Name == f.sessions.CookieName() && c.Value != "" {
			return true
		}
	}
	return false
}

func (f fixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(ctx, query, args...); err != nil {
		t.Fatal(err)
	}
}

type event struct {
	Action, Outcome, ActorType, ActorID, TargetType string
	Details                                         map[string]any
}

// events returns the audit log of the realm, oldest first.
func (f fixture) events(t *testing.T, realm string) []event {
	t.Helper()
	rows, err := f.pool.Query(ctx, "SELECT action, outcome, actor_type, actor_id, target_type, details FROM audit_events WHERE tenant_id = $1 ORDER BY id", realm)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []event
	for rows.Next() {
		var e event
		var details []byte
		if err := rows.Scan(&e.Action, &e.Outcome, &e.ActorType, &e.ActorID, &e.TargetType, &details); err != nil {
			t.Fatal(err)
		}
		_ = json.Unmarshal(details, &e.Details)
		out = append(out, e)
	}
	return out
}

func (f fixture) count(t *testing.T, realm, action, outcome string) int {
	t.Helper()
	n := 0
	for _, e := range f.events(t, realm) {
		if e.Action == action && e.Outcome == outcome {
			n++
		}
	}
	return n
}

func (f fixture) last(t *testing.T, realm, action string) event {
	t.Helper()
	events := f.events(t, realm)
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Action == action {
			return events[i]
		}
	}
	t.Fatalf("no %s event in %s: %v", action, realm, events)
	return event{}
}

func TestSignInSetsAStrictCookieAndOpensASession(t *testing.T) {
	f := newFixture(t)
	res := f.signIn(t, "", "root@system.example", password)
	if res.status != 200 || res.body["status"] != "authenticated" || res.body["realm"] != "system" || res.body["name"] != "ROOT" {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if res.header.Get("Cache-Control") != "no-store" {
		t.Error("the answer can be cached")
	}
	var cookie *http.Cookie
	for _, c := range res.cookies {
		cookie = c
	}
	if cookie == nil || cookie.Name != "__Host-tugra_panel" || cookie.Path != "/" || cookie.Domain != "" ||
		!cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge != int(panelsession.MaxLifetime.Seconds()) {
		t.Fatalf("cookie %+v", cookie)
	}
	if strings.Contains(res.raw, cookie.Value) {
		t.Error("the body repeats the cookie, which scripts must not read")
	}
	if res.body["csrf_token"] == "" || res.body["csrf_token"] == nil {
		t.Error("no CSRF token")
	}
	var stored int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM panel_sessions WHERE tenant_id = 'system' AND ended_at IS NULL AND encode(token_hash, 'escape') <> $1", cookie.Value).Scan(&stored); err != nil || stored != 1 {
		t.Errorf("stored sessions %d, %v: only a hash of the token may be stored", stored, err)
	}
	if e := f.last(t, "system", "panel.sign_in"); e.Outcome != "success" || e.ActorID != f.users["root"].Subject() || !slices.Equal(anyStrings(e.Details["amr"]), []string{"pwd"}) {
		t.Errorf("event %+v", e)
	}
	// The username works as well as the email address.
	if res := f.signIn(t, "system", "root@system.example", password); res.status != 200 {
		t.Errorf("explicit realm: %d %s", res.status, res.raw)
	}
}

func anyStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, s := range list {
		out = append(out, fmt.Sprint(s))
	}
	return out
}

func TestEverySignInGetsANewTokenAndEndsTheEarlierSession(t *testing.T) {
	f := newFixture(t)
	first, _ := f.login(t, "acme", "ann@acme.example")
	// A browser that signs in again sends the cookie it has. A token that was
	// planted before the sign-in is of no use.
	res := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in", cookie: first, body: map[string]any{"realm": "acme", "login": "ann@acme.example", "password": password}})
	second := cookieOf(t, f, res)
	if second == first {
		t.Fatal("the token did not change at the sign-in")
	}
	if res := f.do(t, call{method: "GET", path: "/api/v1/panel/session", cookie: first}); res.status != 401 {
		t.Errorf("the earlier session still works: %d %s", res.status, res.raw)
	}
	if res := f.do(t, call{method: "GET", path: "/api/v1/panel/session", cookie: second}); res.status != 200 {
		t.Errorf("the new session does not work: %d %s", res.status, res.raw)
	}
}

func TestWrongLoginPasswordRealmAndMissingAccessLookAlike(t *testing.T) {
	f := newFixture(t)
	answers := map[string]reply{
		"wrong password":         f.signIn(t, "acme", "ann@acme.example", "not the password"),
		"unknown login":          f.signIn(t, "acme", "nobody@acme.example", "not the password"),
		"unknown realm":          f.signIn(t, "nowhere", "ann@acme.example", password),
		"no tugra: permission":   f.signIn(t, "acme", "bob@acme.example", password),
		"user of another tenant": f.signIn(t, "acme", "gus@globex.example", password),
		"tenant user, system":    f.signIn(t, "", "ann@acme.example", password),
	}
	for name, res := range answers {
		if res.status != 401 || res.raw != answers["wrong password"].raw || hasCookie(f, res) {
			t.Errorf("%s: %d %s %v", name, res.status, res.raw, res.cookies)
		}
	}
	reasons := map[any]int{}
	for _, e := range f.events(t, "acme") {
		if e.Action == "panel.sign_in" && e.Outcome == "failure" && e.ActorType == "anonymous" {
			reasons[e.Details["reason"]]++
		}
	}
	if reasons["no_access"] != 1 || reasons["invalid_credentials"] != 3 {
		t.Errorf("reasons %v", reasons)
	}
	for _, e := range f.events(t, "acme") {
		for k, v := range e.Details {
			if strings.Contains(fmt.Sprint(k, v), "ann@") || strings.Contains(fmt.Sprint(k, v), password) {
				t.Errorf("event holds what was typed: %+v", e)
			}
		}
	}
	// Both are checked again when a second step finishes the sign-in, see the
	// tests of the second factor.
}

func TestSignInDemandsAPageOfTugraAndJSON(t *testing.T) {
	f := newFixture(t)
	body := map[string]any{"realm": "acme", "login": "ann@acme.example", "password": password}
	for name, headers := range map[string]map[string]string{
		"other site":          {"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"},
		"other origin":        {"Sec-Fetch-Site": "", "Origin": "https://evil.example"},
		"same site, sibling":  {"Sec-Fetch-Site": "same-site", "Origin": "https://sibling.example.com"},
		"neither header":      {"Sec-Fetch-Site": "", "Origin": ""},
		"null origin, no fsm": {"Sec-Fetch-Site": "", "Origin": "null"},
	} {
		res := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in", body: body, headers: headers})
		if res.status != 403 || res.body["error"] != "csrf_failed" || hasCookie(f, res) {
			t.Errorf("%s: %d %s", name, res.status, res.raw)
		}
	}
	// A form of another site cannot send JSON.
	res := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in", body: body, headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}})
	if res.status != 400 {
		t.Errorf("form: %d %s", res.status, res.raw)
	}
	// An older browser that sends only Origin is let through when it is ours.
	res = f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in", body: body, headers: map[string]string{"Sec-Fetch-Site": ""}})
	if res.status != 200 {
		t.Errorf("origin only: %d %s", res.status, res.raw)
	}
	// Unknown fields and a second document are not ignored, nor is a bad body.
	for _, raw := range []string{`{`, `[]`, `{"login":"a","password":"b"} {}`, `{"login":"","password":""}`} {
		req, _ := http.NewRequest("POST", f.url+"/api/v1/panel/sign-in", strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", publicURL)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != 400 {
			t.Errorf("%q: %d", raw, res.StatusCode)
		}
	}
}

func TestSignInHasTheLimitsOfEverySignIn(t *testing.T) {
	f := newFixture(t)
	var last reply
	for range 6 {
		last = f.signIn(t, "acme", "ann@acme.example", "wrong password")
		if last.status == 429 {
			break
		}
	}
	if last.status != 429 || last.header.Get("Retry-After") == "" || last.body["error"] != "too_many_attempts" {
		t.Fatalf("%d %s", last.status, last.raw)
	}
	// The lockout holds for the right password too.
	if res := f.signIn(t, "acme", "ann@acme.example", password); res.status != 429 || hasCookie(f, res) {
		t.Errorf("right password while locked: %d %s", res.status, res.raw)
	}
	if f.count(t, "acme", "panel.sign_in", "failure") < 6 {
		t.Error("the failures are not in the audit log")
	}
	if e := f.last(t, "acme", "panel.sign_in"); e.Details["reason"] != "rate_limited" {
		t.Errorf("event %+v", e)
	}
}

// code is the code for now. The store accepts a code once, so the step it
// remembers is forgotten: each call is a new code for the test.
func (f fixture) code(t *testing.T, secret string) string {
	t.Helper()
	f.exec(t, "UPDATE totp_factors SET last_used_step = 0")
	return totptest.Code(t, secret, 0)
}

func wrongCode(t *testing.T, secret string) string {
	t.Helper()
	for n := range 1_000_000 {
		c := fmt.Sprintf("%06d", n)
		if !slices.Contains([]string{totptest.Code(t, secret, -1), totptest.Code(t, secret, 0), totptest.Code(t, secret, 1)}, c) {
			return c
		}
	}
	panic("unreachable")
}

func (f fixture) policy(t *testing.T, realm, policy string) {
	t.Helper()
	f.exec(t, "UPDATE tenants SET mfa_policy = $2 WHERE id = $1", realm, policy)
}

// enrol sets up a factor for the user of the realm through the panel's own
// sign-in, and returns its secret.
func (f fixture) enrol(t *testing.T, realm, login string) string {
	t.Helper()
	f.policy(t, realm, "required")
	res := f.signIn(t, realm, login, password)
	challenge := res.body["challenge"].(string)
	if res.status != 200 || res.body["status"] != "mfa_enrollment_required" {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	set := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa/enroll", body: map[string]any{"realm": realm, "challenge": challenge, "enrolment_code": f.adminCode(t, realm, login)}})
	secret, _ := set.body["secret"].(string)
	if set.status != 200 || secret == "" {
		t.Fatalf("enroll: %d %s", set.status, set.raw)
	}
	done := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa/confirm", body: map[string]any{"realm": realm, "challenge": challenge, "code": f.code(t, secret)}})
	if done.status != 200 || done.body["status"] != "authenticated" {
		t.Fatalf("confirm: %d %s", done.status, done.raw)
	}
	return secret
}

func TestSecondFactorIsAskedForAndGivesNoSessionBeforeTheCode(t *testing.T) {
	f := newFixture(t)
	secret := f.enrol(t, "acme", "ann@acme.example")
	f.policy(t, "acme", "optional") // a user who has a factor is asked under every policy

	res := f.signIn(t, "acme", "ann@acme.example", password)
	challenge, _ := res.body["challenge"].(string)
	if res.status != 200 || res.body["status"] != "mfa_required" || challenge == "" || hasCookie(f, res) || res.body["csrf_token"] != nil {
		t.Fatalf("%d %s %v", res.status, res.raw, res.cookies)
	}
	if f.count(t, "acme", "panel.sign_in", "success") != 1 { // the one of the enrolment
		t.Error("a sign-in that needs a code left its event before the code")
	}
	mfa := func(code string) reply {
		return f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa", body: map[string]any{"realm": "acme", "challenge": challenge, "code": code}})
	}
	if bad := mfa(wrongCode(t, secret)); bad.status != 401 || bad.body["error"] != "invalid_code" || hasCookie(f, bad) {
		t.Errorf("wrong code: %d %s", bad.status, bad.raw)
	}
	if e := f.last(t, "acme", "user.mfa_verify"); e.Outcome != "failure" || e.Details["reason"] != "invalid_code" || e.Details["via"] != "panel" {
		t.Errorf("event %+v", e)
	}
	// The challenge is for the panel and for the realm. Another realm cannot use it.
	other := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa", body: map[string]any{"realm": "globex", "challenge": challenge, "code": f.code(t, secret)}})
	if other.status != 400 || other.body["error"] != "invalid_challenge" {
		t.Errorf("other realm: %d %s", other.status, other.raw)
	}
	done := mfa(f.code(t, secret))
	if done.status != 200 || done.body["status"] != "authenticated" || !hasCookie(f, done) {
		t.Fatalf("%d %s", done.status, done.raw)
	}
	if e := f.last(t, "acme", "panel.sign_in"); e.Outcome != "success" || !slices.Equal(anyStrings(e.Details["amr"]), []string{"pwd", "otp", "mfa"}) {
		t.Errorf("event %+v", e)
	}
	// A challenge works once.
	if again := mfa(f.code(t, secret)); again.status != 400 || again.body["error"] != "invalid_challenge" || hasCookie(f, again) {
		t.Errorf("reuse: %d %s", again.status, again.raw)
	}
	// A challenge for a code is not one for a set-up.
	res = f.signIn(t, "acme", "ann@acme.example", password)
	wrong := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa/enroll", body: map[string]any{"realm": "acme", "challenge": res.body["challenge"]}})
	if wrong.status != 400 {
		t.Errorf("enroll with a verify challenge: %d %s", wrong.status, wrong.raw)
	}
	// Nothing answers without a challenge.
	for _, path := range []string{"/sign-in/mfa", "/sign-in/mfa/enroll", "/sign-in/mfa/confirm"} {
		if res := f.do(t, call{method: "POST", path: "/api/v1/panel" + path, body: map[string]any{"realm": "acme", "challenge": "nothing", "code": "123456"}}); res.status != 400 || hasCookie(f, res) {
			t.Errorf("%s: %d %s", path, res.status, res.raw)
		}
	}
}

func TestCodeLockoutIsTheSameAsEverywhere(t *testing.T) {
	f := newFixture(t)
	secret := f.enrol(t, "acme", "ann@acme.example")
	res := f.signIn(t, "acme", "ann@acme.example", password)
	challenge := res.body["challenge"]
	var last reply
	for range 6 {
		last = f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa", body: map[string]any{"realm": "acme", "challenge": challenge, "code": wrongCode(t, secret)}})
		if last.status == 429 {
			break
		}
	}
	if last.status != 429 || last.header.Get("Retry-After") == "" {
		t.Fatalf("%d %s", last.status, last.raw)
	}
	// The right code does not help while the user is locked out.
	if res := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa", body: map[string]any{"realm": "acme", "challenge": challenge, "code": f.code(t, secret)}}); res.status != 429 || hasCookie(f, res) {
		t.Errorf("%d %s", res.status, res.raw)
	}
	if e := f.last(t, "acme", "user.mfa_verify"); e.Details["reason"] != "rate_limited" {
		t.Errorf("event %+v", e)
	}
}

func TestEnrolmentWhenThePolicyIsRequired(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "system", "required")
	res := f.signIn(t, "", "root@system.example", password)
	challenge := res.body["challenge"]
	if res.status != 200 || res.body["status"] != "mfa_enrollment_required" || hasCookie(f, res) {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	// A code cannot finish a sign-in that has no factor yet.
	if res := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa", body: map[string]any{"challenge": challenge, "code": "123456"}}); res.status != 400 {
		t.Errorf("verify with an enrol challenge: %d %s", res.status, res.raw)
	}
	if bare := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa/enroll", body: map[string]any{"challenge": challenge}}); bare.status != 401 || bare.body["error"] != "enrolment_code_required" || hasCookie(f, bare) {
		t.Fatalf("without a code: %d %s", bare.status, bare.raw)
	}
	set := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa/enroll", body: map[string]any{"challenge": challenge, "enrolment_code": f.adminCode(t, "system", "root@system.example")}})
	secret, _ := set.body["secret"].(string)
	qr, _ := set.body["qr"].(map[string]any)
	if set.status != 200 || secret == "" || !strings.HasPrefix(fmt.Sprint(set.body["uri"]), "otpauth://totp/") ||
		qr["size"] == nil || !strings.HasPrefix(fmt.Sprint(qr["path"]), "M") || hasCookie(f, set) {
		t.Fatalf("%d %s", set.status, set.raw)
	}
	// A wrong code leaves no factor and no session.
	if bad := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa/confirm", body: map[string]any{"challenge": challenge, "code": wrongCode(t, secret)}}); bad.status != 401 || hasCookie(f, bad) {
		t.Errorf("wrong code: %d %s", bad.status, bad.raw)
	}
	if e := f.last(t, "system", "user.mfa_enroll"); e.Outcome != "failure" || e.Details["via"] != "panel" {
		t.Errorf("event %+v", e)
	}
	done := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa/confirm", body: map[string]any{"challenge": challenge, "code": f.code(t, secret)}})
	if done.status != 200 || done.body["status"] != "authenticated" || !hasCookie(f, done) {
		t.Fatalf("%d %s", done.status, done.raw)
	}
	if e := f.last(t, "system", "user.mfa_enroll"); e.Outcome != "success" || e.Details["via"] != "panel" {
		t.Errorf("event %+v", e)
	}
	// The factor is there: the next sign-in asks for a code, not for a set-up.
	if next := f.signIn(t, "", "root@system.example", password); next.body["status"] != "mfa_required" {
		t.Errorf("%d %s", next.status, next.raw)
	}
	// A challenge cannot be used twice.
	if again := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa/confirm", body: map[string]any{"challenge": challenge, "code": f.code(t, secret)}}); again.status != 400 {
		t.Errorf("reuse: %d %s", again.status, again.raw)
	}
}

func TestAChallengeDoesNotOutliveTheAccessOfItsUser(t *testing.T) {
	f := newFixture(t)
	secret := f.enrol(t, "acme", "ann@acme.example")
	f.policy(t, "acme", "optional")
	res := f.signIn(t, "acme", "ann@acme.example", password)
	// Ann loses her last permission of Tugra between the password and the code.
	f.exec(t, "DELETE FROM user_roles WHERE tenant_id = 'acme' AND user_id = $1", f.users["ann"].ID)
	done := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa", body: map[string]any{"realm": "acme", "challenge": res.body["challenge"], "code": f.code(t, secret)}})
	if done.status != 401 || done.body["error"] != "invalid_credentials" || hasCookie(f, done) {
		t.Errorf("%d %s", done.status, done.raw)
	}
}

// signed returns a call of the page with a session.
func signed(method, path, cookie, csrf string, body any) call {
	return call{method: method, path: path, cookie: cookie, csrf: csrf, body: body}
}

func TestSessionAnswerKeepsTheSessionAcrossAReload(t *testing.T) {
	f := newFixture(t)
	cookie, csrf := f.login(t, "acme", "ann@acme.example")
	res := f.do(t, signed("GET", "/api/v1/panel/session", cookie, "", nil))
	if res.status != 200 || res.body["csrf_token"] != csrf || res.body["realm"] != "acme" || res.body["login"] != "ann@acme.example" || res.header.Get("Cache-Control") != "no-store" {
		t.Errorf("%d %s", res.status, res.raw)
	}
	expires, err := time.Parse(time.RFC3339, res.body["expires_at"].(string))
	if err != nil || time.Until(expires) > panelsession.IdleTimeout || time.Until(expires) < panelsession.IdleTimeout-time.Minute {
		t.Errorf("expires_at %v %v", res.body["expires_at"], err)
	}
	if res := f.do(t, call{method: "GET", path: "/api/v1/panel/session"}); res.status != 401 || res.body["error"] != "invalid_session" {
		t.Errorf("no cookie: %d %s", res.status, res.raw)
	}
	// A cookie that is not a token is as good as none, and is forgotten.
	bad := f.do(t, call{method: "GET", path: "/api/v1/panel/session", cookie: "junk"})
	if bad.status != 401 || len(bad.cookies) != 1 || bad.cookies[0].MaxAge >= 0 {
		t.Errorf("junk cookie: %d %v", bad.status, bad.cookies)
	}
	// Another site cannot read the token of the page, even with the cookie.
	cross := f.do(t, call{method: "GET", path: "/api/v1/panel/session", cookie: cookie, headers: map[string]string{"Sec-Fetch-Site": "cross-site"}})
	if cross.status != 403 || strings.Contains(cross.raw, csrf) {
		t.Errorf("cross-site: %d %s", cross.status, cross.raw)
	}
}

func TestManagementAPIWithTheSession(t *testing.T) {
	f := newFixture(t)
	cookie, csrf := f.login(t, "acme", "ann@acme.example")

	me := f.do(t, signed("GET", "/api/v1/me", cookie, "", nil))
	if me.status != 200 || me.body["realm"] != "acme" || me.body["type"] != "user" || me.body["system"] != false || me.body["subject"] != f.users["ann"].Subject() {
		t.Fatalf("me: %d %s", me.status, me.raw)
	}
	if got := anyStrings(me.body["permissions"]); !slices.Equal(got, []string{"tugra:roles:read", "tugra:users:read", "tugra:users:write"}) {
		t.Errorf("permissions %v", got)
	}
	if list := f.do(t, signed("GET", "/api/v1/tenants/acme/users", cookie, "", nil)); list.status != 200 {
		t.Errorf("list: %d %s", list.status, list.raw)
	}
	// The realm decides: acme's administrator reaches nothing of globex, nothing
	// of the instance, and nothing she has no permission for.
	for _, path := range []string{"/api/v1/tenants/globex/users", "/api/v1/tenants", "/api/v1/tenants/acme/settings", "/api/v1/tenants/acme/clients"} {
		if res := f.do(t, signed("GET", path, cookie, "", nil)); res.status != 403 {
			t.Errorf("%s: %d %s", path, res.status, res.raw)
		}
	}
	// A system administrator manages every tenant and the instance.
	root, rootCSRF := f.login(t, "", "root@system.example")
	for _, path := range []string{"/api/v1/tenants", "/api/v1/tenants/globex/users", "/api/v1/tenants/acme/settings"} {
		if res := f.do(t, signed("GET", path, root, "", nil)); res.status != 200 {
			t.Errorf("system %s: %d %s", path, res.status, res.raw)
		}
	}
	if res := f.do(t, signed("POST", "/api/v1/tenants/acme/signing-keys/rotate", root, rootCSRF, nil)); res.status != 204 {
		t.Errorf("system-only call by the system realm: %d %s", res.status, res.raw)
	}
	// What only a system administrator may do stays that way for a tenant's.
	if res := f.do(t, signed("POST", "/api/v1/tenants/acme/signing-keys/rotate", cookie, csrf, nil)); res.status != 403 {
		t.Errorf("system-only call by a tenant: %d %s", res.status, res.raw)
	}
	// The escalation rule applies: Ann cannot give a role that holds a permission of Tugra that she lacks.
	create := f.do(t, signed("POST", "/api/v1/tenants/acme/users", cookie, csrf, map[string]any{"email": "carl@acme.example", "password": password}))
	if create.status != 201 {
		t.Fatalf("create: %d %s", create.status, create.raw)
	}
	if err := directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "settings-admin", Permissions: []string{"tugra:settings:write"}}); err != nil {
		t.Fatal(err)
	}
	carl := create.body["id"].(string)
	if res := f.do(t, signed("PUT", "/api/v1/tenants/acme/users/"+carl+"/roles/settings-admin", cookie, csrf, nil)); res.status != 403 || res.body["error"] != "escalation" {
		t.Errorf("escalation: %d %s", res.status, res.raw)
	}
	if f.count(t, "acme", "user.role_assign", "denied") != 1 {
		t.Error("the refusal is not in the audit log")
	}
	// A change made in the panel says so in the audit log.
	if e := f.last(t, "acme", "user.create"); e.Outcome != "success" || e.Details["panel"] != true || e.ActorID != f.users["ann"].Subject() {
		t.Errorf("event %+v", e)
	}
}

func TestChangesNeedTheTokenAndAPageOfTugra(t *testing.T) {
	f := newFixture(t)
	cookie, csrf := f.login(t, "acme", "ann@acme.example")
	body := map[string]any{"email": "dora@acme.example", "password": password}
	post := func(name string, c call, want int, wantError string) {
		t.Helper()
		res := f.do(t, c)
		if res.status != want || (wantError != "" && res.body["error"] != wantError) {
			t.Errorf("%s: %d %s", name, res.status, res.raw)
		}
	}
	base := signed("POST", "/api/v1/tenants/acme/users", cookie, csrf, body)
	with := func(c call, headers map[string]string) call { c.headers = headers; return c }
	noToken := base
	noToken.csrf = ""
	post("no token", noToken, 403, "csrf_failed")
	wrongToken := base
	wrongToken.csrf = "AAAA" + csrf[4:]
	post("wrong token", wrongToken, 403, "csrf_failed")
	// The token of another session is no token of this one.
	otherCookie, otherCSRF := f.login(t, "acme", "ann@acme.example")
	foreign := base
	foreign.csrf = otherCSRF
	post("token of another session", foreign, 403, "csrf_failed")
	_ = otherCookie
	post("cross-site", with(base, map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}), 403, "csrf_failed")
	post("same-site sibling", with(base, map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "https://sibling.example.com"}), 403, "csrf_failed")
	post("other Origin, no fetch metadata", with(base, map[string]string{"Sec-Fetch-Site": "", "Origin": "https://evil.example"}), 403, "csrf_failed")
	post("no origin information", with(base, map[string]string{"Sec-Fetch-Site": "", "Origin": ""}), 403, "csrf_failed")
	if n := f.count(t, "acme", "user.create", "success"); n != 0 {
		t.Fatalf("%d users were created by refused requests", n)
	}
	post("from the panel", base, 201, "")
	// A request that only reads needs no token, but still no other site.
	post("read without token", signed("GET", "/api/v1/tenants/acme/users", cookie, "", nil), 200, "")
	post("read from another site", call{method: "GET", path: "/api/v1/tenants/acme/users", cookie: cookie, headers: map[string]string{"Sec-Fetch-Site": "same-site"}}, 403, "csrf_failed")
	post("read by typing the address", call{method: "GET", path: "/api/v1/tenants/acme/users", cookie: cookie, headers: map[string]string{"Sec-Fetch-Site": "none", "Origin": ""}}, 200, "")
	// Every method that changes something is checked, also DELETE and PUT.
	bob := "/api/v1/tenants/acme/users/" + f.users["bob"].Subject()
	post("PUT", call{method: "PUT", path: bob + "/state", cookie: cookie, body: map[string]any{"state": "suspended"}}, 403, "csrf_failed")
	post("DELETE", call{method: "DELETE", path: bob, cookie: cookie}, 403, "csrf_failed")
	if user, err := directory.GetUser(ctx, f.pool, "acme", f.users["bob"].ID); err != nil || user.State != "active" {
		t.Errorf("bob %+v %v", user, err)
	}
}

func TestATokenIsJudgedByTheTokenAndCORSStaysClosed(t *testing.T) {
	f := newFixture(t)
	cookie, _ := f.login(t, "acme", "ann@acme.example")
	// A request with an Authorization header is a request of a client. The
	// cookie that comes with it neither helps nor hurts: a bad token is refused.
	res := f.do(t, call{method: "GET", path: "/api/v1/me", cookie: cookie, headers: map[string]string{"Authorization": "Bearer nonsense"}})
	if res.status != 401 || res.body["error"] != "invalid_token" {
		t.Errorf("%d %s", res.status, res.raw)
	}
	// The session does not work as a token anywhere else.
	if res := f.do(t, call{method: "GET", path: "/api/v1/me", headers: map[string]string{"Authorization": "Bearer " + cookie}}); res.status != 401 {
		t.Errorf("cookie value as a token: %d %s", res.status, res.raw)
	}
	// No answer allows another origin to read it, and the preflight is not answered.
	for _, c := range []call{
		signed("GET", "/api/v1/me", cookie, "", nil),
		{method: "GET", path: "/api/v1/panel/session", cookie: cookie},
		{method: "POST", path: "/api/v1/panel/sign-in", body: map[string]any{"login": "x", "password": "y"}},
		{method: "OPTIONS", path: "/api/v1/tenants/acme/users", headers: map[string]string{"Access-Control-Request-Method": "POST", "Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}},
		{method: "OPTIONS", path: "/api/v1/panel/sign-in", headers: map[string]string{"Access-Control-Request-Method": "POST", "Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}},
	} {
		res := f.do(t, c)
		for k := range res.header {
			if strings.HasPrefix(strings.ToLower(k), "access-control-") {
				t.Errorf("%s %s answers with %s", c.method, c.path, k)
			}
		}
	}
	// Without the cookie there is nothing: the API is not open.
	if res := f.do(t, call{method: "GET", path: "/api/v1/me"}); res.status != 401 {
		t.Errorf("%d %s", res.status, res.raw)
	}
}

func TestSignOutEndsTheSession(t *testing.T) {
	f := newFixture(t)
	cookie, csrf := f.login(t, "acme", "ann@acme.example")
	if res := f.do(t, signed("DELETE", "/api/v1/panel/session", cookie, "", nil)); res.status != 403 {
		t.Errorf("without the token: %d %s", res.status, res.raw)
	}
	if res := f.do(t, signed("GET", "/api/v1/me", cookie, "", nil)); res.status != 200 {
		t.Fatalf("a refused sign-out ended the session: %d", res.status)
	}
	res := f.do(t, signed("DELETE", "/api/v1/panel/session", cookie, csrf, nil))
	if res.status != 204 || len(res.cookies) != 1 || res.cookies[0].Name != f.sessions.CookieName() || res.cookies[0].MaxAge >= 0 || res.cookies[0].Value != "" {
		t.Fatalf("%d %v", res.status, res.cookies)
	}
	// The cookie is dead on the server, not only in the browser.
	for _, path := range []string{"/api/v1/me", "/api/v1/panel/session"} {
		if res := f.do(t, signed("GET", path, cookie, "", nil)); res.status != 401 {
			t.Errorf("%s after sign-out: %d %s", path, res.status, res.raw)
		}
	}
	if e := f.last(t, "acme", "panel.sign_out"); e.Outcome != "success" || e.ActorID != f.users["ann"].Subject() || e.TargetType != "panel_session" {
		t.Errorf("event %+v", e)
	}
	// Signing out twice is not an error and leaves one event.
	if res := f.do(t, signed("DELETE", "/api/v1/panel/session", cookie, csrf, nil)); res.status != 204 {
		t.Errorf("again: %d", res.status)
	}
	if n := f.count(t, "acme", "panel.sign_out", "success"); n != 1 {
		t.Errorf("%d sign-out events", n)
	}
}

func TestSessionEndsWhenTheAccountChanges(t *testing.T) {
	changes := map[string]func(t *testing.T, f fixture, user directory.User){
		"password change by an administrator": func(t *testing.T, f fixture, u directory.User) {
			if err := directory.SetPassword(ctx, f.pool, "acme", u.ID, "another long password"); err != nil {
				t.Fatal(err)
			}
		},
		"suspension": func(t *testing.T, f fixture, u directory.User) {
			if err := directory.SetState(ctx, f.pool, "acme", u.ID, "suspended"); err != nil {
				t.Fatal(err)
			}
		},
		"deletion": func(t *testing.T, f fixture, u directory.User) {
			if err := directory.SetState(ctx, f.pool, "acme", u.ID, "deleted"); err != nil {
				t.Fatal(err)
			}
		},
		"every session of the user ended": func(t *testing.T, f fixture, u directory.User) {
			if err := directory.EndUserSessions(ctx, f.pool, "acme", u.ID); err != nil {
				t.Fatal(err)
			}
		},
		"reset of the second factor": func(t *testing.T, f fixture, u directory.User) {
			// A factor that is there when the session starts; the reset ends it.
			factors := totp.NewStore(f.pool, mustBox(t), ratelimit.New(f.pool, mustBox(t).Derive("ratelimit")), slog.New(slog.DiscardHandler)).WithClock(totptest.Now)
			enrolment, err := factors.Enroll(ctx, "acme", u.ID, "Tugra", "ann")
			if err != nil {
				t.Fatal(err)
			}
			if err := factors.Confirm(ctx, "acme", u.ID, f.code(t, enrolment.Secret)); err != nil {
				t.Fatal(err)
			}
			if err := factors.Reset(ctx, "acme", u.ID); err != nil {
				t.Fatal(err)
			}
		},
		"loss of the last permission of Tugra": func(t *testing.T, f fixture, u directory.User) {
			if err := directory.RemoveRole(ctx, f.pool, "acme", u.ID, "users-admin"); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			cookie, csrf := f.login(t, "acme", "ann@acme.example")
			if res := f.do(t, signed("GET", "/api/v1/me", cookie, "", nil)); res.status != 200 {
				t.Fatalf("%d", res.status)
			}
			change(t, f, f.users["ann"])
			for _, c := range []call{
				signed("GET", "/api/v1/me", cookie, "", nil),
				signed("GET", "/api/v1/tenants/acme/users", cookie, "", nil),
				signed("POST", "/api/v1/tenants/acme/users", cookie, csrf, map[string]any{"email": "z@acme.example"}),
				signed("GET", "/api/v1/panel/session", cookie, "", nil),
			} {
				if res := f.do(t, c); res.status != 401 || res.body["error"] != "invalid_session" {
					t.Errorf("%s %s after the change: %d %s", c.method, c.path, res.status, res.raw)
				}
			}
		})
	}
}

func mustBox(t *testing.T) *encrypt.Box {
	t.Helper()
	box, err := encrypt.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return box
}

func TestLossOfThePermissionIsRecorded(t *testing.T) {
	f := newFixture(t)
	cookie, _ := f.login(t, "acme", "ann@acme.example")
	if err := directory.RemoveRole(ctx, f.pool, "acme", f.users["ann"].ID, "users-admin"); err != nil {
		t.Fatal(err)
	}
	for range 3 { // once, however often the cookie is tried
		f.do(t, signed("GET", "/api/v1/me", cookie, "", nil))
	}
	n := 0
	for _, e := range f.events(t, "acme") {
		if e.Action == "panel.session_end" {
			n++
			if e.Details["reason"] != "permission_lost" || e.Details["user"] != f.users["ann"].Subject() || e.ActorType != "anonymous" {
				t.Errorf("event %+v", e)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d events", n)
	}
	// She cannot sign in again either, and learns nothing more than a wrong password.
	if res := f.signIn(t, "acme", "ann@acme.example", password); res.status != 401 {
		t.Errorf("%d %s", res.status, res.raw)
	}
}

func TestIdleAndLongestLifetimeEndTheSession(t *testing.T) {
	f := newFixture(t)
	idle, _ := f.login(t, "acme", "ann@acme.example")
	longest, _ := f.login(t, "globex", "gus@globex.example")
	active, _ := f.login(t, "", "root@system.example")
	ok := func(cookie string) int {
		return f.do(t, signed("GET", "/api/v1/me", cookie, "", nil)).status
	}
	f.exec(t, "UPDATE panel_sessions SET last_used_at = now() - $1 * interval '1 second' WHERE tenant_id = 'acme'", panelsession.IdleTimeout.Seconds()+5)
	f.exec(t, "UPDATE panel_sessions SET created_at = now() - $1 * interval '1 second', last_used_at = now() WHERE tenant_id = 'globex'", panelsession.MaxLifetime.Seconds()+5)
	// Refused at once, before the maintenance task runs.
	if ok(idle) != 401 || ok(longest) != 401 || ok(active) != 200 {
		t.Fatal("a session that ran out still works, or a live one does not")
	}
	// A session that is used does not run idle: its use is noted, at most once a minute.
	f.exec(t, "UPDATE panel_sessions SET last_used_at = now() - interval '10 minutes' WHERE tenant_id = 'system'")
	ok(active)
	var age float64
	if err := f.pool.QueryRow(ctx, "SELECT extract(epoch FROM now() - last_used_at) FROM panel_sessions WHERE tenant_id = 'system'").Scan(&age); err != nil || age > 5 {
		t.Errorf("use not noted: %v %v", age, err)
	}
	// The maintenance task ends and records each once, whoever runs it.
	for range 2 {
		if err := f.sessions.Purge(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if e := f.last(t, "acme", "panel.session_end"); e.Details["reason"] != "idle" || e.Details["user"] != f.users["ann"].Subject() {
		t.Errorf("idle event %+v", e)
	}
	if e := f.last(t, "globex", "panel.session_end"); e.Details["reason"] != "longest" {
		t.Errorf("longest event %+v", e)
	}
	if n := f.count(t, "acme", "panel.session_end", "success") + f.count(t, "globex", "panel.session_end", "success") + f.count(t, "system", "panel.session_end", "success"); n != 2 {
		t.Errorf("%d events for 2 sessions", n)
	}
	// Ended sessions are deleted after a while, live ones stay.
	f.exec(t, "UPDATE panel_sessions SET ended_at = now() - interval '31 days' WHERE ended_at IS NOT NULL")
	if err := f.sessions.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM panel_sessions").Scan(&left); err != nil || left != 1 {
		t.Errorf("%d sessions left, %v", left, err)
	}
}

func TestOnlyAHashOfTheTokenIsStoredAndNothingSecretIsLogged(t *testing.T) {
	f := newFixture(t)
	cookie, csrf := f.login(t, "acme", "ann@acme.example")
	var found int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM panel_sessions WHERE token_hash = sha256(convert_to($1, 'UTF8'))", cookie).Scan(&found); err != nil || found != 1 {
		t.Errorf("hash of the token: %d %v", found, err)
	}
	for _, e := range f.events(t, "acme") {
		if raw, _ := json.Marshal(e); strings.Contains(string(raw), cookie) || strings.Contains(string(raw), csrf) || strings.Contains(string(raw), password) {
			t.Errorf("event holds a secret: %s", raw)
		}
	}
}

func TestPanelAPIIsClosedForOtherPathsAndMethods(t *testing.T) {
	f := newFixture(t)
	for _, c := range []call{
		{method: "GET", path: "/api/v1/panel/nothing"},
		{method: "GET", path: "/api/v1/panel/sign-in"},
		{method: "PUT", path: "/api/v1/panel/session"},
	} {
		if res := f.do(t, c); res.status < 400 || res.status >= 500 || hasCookie(f, res) {
			t.Errorf("%s %s: %d %s", c.method, c.path, res.status, res.raw)
		}
	}
}

func TestSameRealmNameGivesNothingInAnother(t *testing.T) {
	// Two users with the same login in two tenants: the cookie of one is the
	// realm of that one.
	f := newFixture(t)
	if _, err := directory.CreateUser(ctx, f.pool, "globex", directory.NewUser{Profile: directory.Profile{Email: "ann@acme.example"}, Password: password}); err != nil {
		t.Fatal(err)
	}
	cookie, _ := f.login(t, "acme", "ann@acme.example")
	if res := f.do(t, signed("GET", "/api/v1/tenants/globex/users", cookie, "", nil)); res.status != 403 {
		t.Errorf("%d %s", res.status, res.raw)
	}
	if res := f.signIn(t, "globex", "ann@acme.example", password); res.status != 401 {
		t.Errorf("a user of globex without permissions: %d", res.status)
	}
	_ = pgtype.UUID{}
}

// A flood of failures from one address leaves a few events and the start of the
// lockout, not a row for each request.
func TestSignInFailuresDoNotFloodTheAuditLog(t *testing.T) {
	f := newFixture(t)
	limited := 0
	for range 300 {
		if f.signIn(t, "acme", "ann@acme.example", "wrong password").status == 429 {
			limited++
		}
	}
	if limited < 280 {
		t.Fatalf("%d answers were refused", limited)
	}
	events := f.events(t, "acme")
	rows := 0
	reasons := map[any]int{}
	for _, e := range events {
		if e.Action == "panel.sign_in" {
			rows++
			reasons[e.Details["reason"]]++
		}
	}
	// 5 wrong passwords and the start of each lockout (of the account and of the
	// address), and nothing for the 290 refusals after them.
	if rows > 8 || reasons["invalid_credentials"] != 5 || reasons["rate_limited"] < 1 || reasons["rate_limited"] > 2 {
		t.Errorf("%d rows: %v", rows, reasons)
	}
}

func TestMFAChallengeGuessesAreLimitedAndNotFlooding(t *testing.T) {
	f := newFixture(t)
	body := func(i int) map[string]any {
		return map[string]any{"realm": "acme", "challenge": fmt.Sprintf("guess-%d", i), "code": "123456"}
	}
	statuses := map[int]int{}
	for i := range 80 {
		statuses[f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa", body: body(i)}).status]++
	}
	if statuses[429] < 40 || statuses[400] != ratelimit.PanelChallenge.Source.Max {
		t.Errorf("answers: %v", statuses)
	}
	rows := f.count(t, "acme", "panel.sign_in", "failure")
	if rows > ratelimit.AnonymousFailure.Source.Max+2 {
		t.Errorf("%d audit rows", rows)
	}
}

// A realm that does not exist answers and counts like one that does, so that
// the answer and its time do not tell the two apart.
func TestUnknownRealmCountsAgainstTheAddress(t *testing.T) {
	f := newFixture(t)
	last := 0
	for range ratelimit.SignIn.Source.Max + 1 {
		last = f.signIn(t, "nowhere", "ann@acme.example", "wrong password").status
	}
	if last != 429 {
		t.Errorf("the attempt over the limit: %d", last)
	}
	// The address is now over its limit in the system realm, where the attempts
	// are counted, as it would be after as many wrong passwords there.
	if res := f.signIn(t, "", "root@system.example", password); res.status != 429 {
		t.Errorf("a real realm: %d %s", res.status, res.raw)
	}
	if got := f.count(t, "acme", "panel.sign_in", "failure"); got > 1 {
		t.Errorf("%d events in a realm that was not asked", got)
	}
}

// adminCode issues an enrolment code of the user, as an administrator would.
func (f fixture) adminCode(t *testing.T, realm, login string) string {
	t.Helper()
	if realm == "" {
		realm = directory.SystemTenant
	}
	user, err := directory.UserByLogin(ctx, f.pool, realm, login)
	if err != nil {
		t.Fatal(err)
	}
	code, err := f.kit.Store.Issue(ctx, realm, user.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// The first factor gives its recovery codes with the session, once. A code
// signs in instead of the code of the app, and only once.
func TestPanelRecoveryCodes(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "acme", "required")
	res := f.signIn(t, "acme", "ann@acme.example", password)
	challenge := res.body["challenge"].(string)
	set := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa/enroll", body: map[string]any{"realm": "acme", "challenge": challenge, "enrolment_code": f.adminCode(t, "acme", "ann@acme.example")}})
	secret, _ := set.body["secret"].(string)
	done := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa/confirm", body: map[string]any{"realm": "acme", "challenge": challenge, "code": f.code(t, secret)}})
	codes := anyStrings(done.body["recovery_codes"])
	if done.status != 200 || len(codes) != 10 || !hasCookie(f, done) || done.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s", done.status, done.raw)
	}
	f.policy(t, "acme", "optional")

	signInWith := func(code string) reply {
		res := f.signIn(t, "acme", "ann@acme.example", password)
		return f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa", body: map[string]any{"realm": "acme", "challenge": res.body["challenge"], "code": code}})
	}
	ok := signInWith(strings.ToUpper(codes[0]))
	if ok.status != 200 || ok.body["status"] != "authenticated" || !hasCookie(f, ok) || ok.body["recovery_codes"] != nil {
		t.Fatalf("a recovery code: %d %s", ok.status, ok.raw)
	}
	if again := signInWith(codes[0]); again.status != 401 || again.body["error"] != "invalid_code" || hasCookie(f, again) {
		t.Errorf("a used code: %d %s", again.status, again.raw)
	}
	if e := f.last(t, "acme", "user.mfa_recovery_use"); e.Outcome != "success" || e.Details["codes_left"] != float64(9) {
		t.Errorf("event %+v", e)
	}
}
