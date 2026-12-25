package oauth_test

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/suspicious"
	"github.com/tugrahq/tugra/internal/totp/totptest"
)

func totpCode(t *testing.T, secret string, steps int) string {
	t.Helper()
	return totptest.Code(t, secret, steps)
}

// withFactor gives ada a confirmed factor and returns its secret.
func (f *authFixture) withFactor(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	e, err := f.factors.Enroll(ctx, "acme", f.ada.ID, "Acme", "ada@acme.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.factors.Confirm(ctx, "acme", f.ada.ID, totpCode(t, e.Secret, -1)); err != nil {
		t.Fatal(err)
	}
	return e.Secret
}

func (f *authFixture) policy(t *testing.T, policy string) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), `UPDATE tenants SET mfa_policy = $1 WHERE id = 'acme'`, policy); err != nil {
		t.Fatal(err)
	}
}

func (f *authFixture) ssoAMR(t *testing.T) []string {
	t.Helper()
	var amr []string
	if err := f.pool.QueryRow(context.Background(), `SELECT amr FROM sso_sessions WHERE tenant_id = 'acme' ORDER BY created_at DESC LIMIT 1`).Scan(&amr); err != nil {
		t.Fatal(err)
	}
	return amr
}

func (f *authFixture) ssoCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM sso_sessions`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// secondStep is the code page that a right password leads to.
type secondStep struct {
	path    string
	cookies []*http.Cookie
}

func (f *authFixture) page(t *testing.T, s secondStep) reply {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.url+s.path, nil)
	for _, c := range s.cookies {
		req.AddCookie(c)
	}
	return send(t, req)
}

// code sends a code from the page of the step, as a browser would.
func (f *authFixture) code(t *testing.T, s secondStep, code string) reply {
	t.Helper()
	form := formOf(t, f.page(t, s).body)
	form.Set("code", code)
	u, _ := url.Parse(s.path)
	req, _ := http.NewRequest(http.MethodPost, f.url+u.Path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sameSite(req)
	for _, c := range s.cookies {
		req.AddCookie(c)
	}
	return send(t, req)
}

// prove types an enrolment code that an administrator issued, on the page of the
// step, and returns the page that follows.
func (f *authFixture) prove(t *testing.T, s secondStep) reply {
	t.Helper()
	code, err := f.kit.Store.Issue(context.Background(), "acme", f.ada.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	form := formOf(t, f.page(t, s).body)
	form.Set("action", "prove")
	form.Set("enrolment_code", code)
	u, _ := url.Parse(s.path)
	req, _ := http.NewRequest(http.MethodPost, f.url+u.Path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sameSite(req)
	for _, c := range s.cookies {
		req.AddCookie(c)
	}
	return send(t, req)
}

func stepOf(t *testing.T, res reply) secondStep {
	t.Helper()
	loc := res.location(t)
	if res.StatusCode != http.StatusSeeOther || loc.Path != "/t/acme/login/mfa" || loc.Query().Get("step") == "" {
		t.Fatalf("%d, redirect %s\n%s", res.StatusCode, loc, res.body)
	}
	if ssoCookie(res) != nil {
		t.Fatal("a single sign-on cookie before the second factor")
	}
	return secondStep{path: loc.Path + "?" + loc.RawQuery, cookies: res.Cookies()}
}

// password opens the sign-in page of an authorization request and sends the
// password.
func (f *authFixture) password(t *testing.T, q url.Values, cookies ...*http.Cookie) reply {
	t.Helper()
	page := f.get(t, "acme", q, func(r *http.Request) {
		for _, c := range cookies {
			r.AddCookie(c)
		}
	}).location(t)
	if page.Path != "/t/acme/login" {
		t.Fatalf("redirect %s", page)
	}
	req, _ := http.NewRequest(http.MethodGet, f.url+page.Path+"?"+page.RawQuery, nil)
	form := formOf(t, send(t, req).body)
	form.Set("login", "ada@acme.com")
	form.Set("password", password)
	req, _ = http.NewRequest(http.MethodPost, f.url+"/t/acme/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sameSite(req)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return send(t, req)
}

var secretOnPage = regexp.MustCompile(`<span class="secret">([A-Z2-7 ]+)</span>`)

func TestBrowserSignInWithASecondFactor(t *testing.T) {
	f := newAuthFixture(t)
	secret := f.withFactor(t)
	q := valid("scope", "openid profile offline_access", "code_challenge", pkce, "code_challenge_method", "S256")

	step := stepOf(t, f.password(t, q))
	if f.ssoCount(t) != 0 {
		t.Fatal("a single sign-on session before the second factor")
	}
	if res := f.code(t, step, "000000"); res.StatusCode != http.StatusUnauthorized || res.Header.Get("Location") != "" {
		t.Fatalf("wrong code: %d", res.StatusCode)
	}
	done := f.code(t, step, totpCode(t, secret, 0))
	back := done.location(t)
	cookie := ssoCookie(done)
	if done.StatusCode != http.StatusSeeOther && done.StatusCode != http.StatusFound || !strings.HasPrefix(back.String(), callback+"?code=") || back.Query().Get("state") != "xyz" || cookie == nil {
		t.Fatalf("%d %s", done.StatusCode, back)
	}
	if got := f.ssoAMR(t); !slices.Equal(got, []string{"pwd", "otp", "mfa"}) {
		t.Errorf("session amr %v", got)
	}

	tok := f.exchange(t, "acme", "web", f.secrets["acme/web"], codeForm(back.Query().Get("code")))
	if tok.status != http.StatusOK {
		t.Fatalf("%d %v", tok.status, tok.body)
	}
	for name, jws := range map[string]string{"access": tok.body["access_token"].(string), "id": tok.body["id_token"].(string)} {
		if got := claimsOf(t, jws)["amr"]; !slices.Equal(anyStrings(got), []string{"pwd", "otp", "mfa"}) {
			t.Errorf("%s token amr %v", name, got)
		}
	}
	// A refresh says the same.
	refreshed := f.exchange(t, "acme", "web", f.secrets["acme/web"], url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.body["refresh_token"].(string)}})
	if refreshed.status != http.StatusOK {
		t.Fatalf("refresh %d %v", refreshed.status, refreshed.body)
	}
	for name, jws := range map[string]string{"access": refreshed.body["access_token"].(string), "id": refreshed.body["id_token"].(string)} {
		if got := claimsOf(t, jws)["amr"]; !slices.Equal(anyStrings(got), []string{"pwd", "otp", "mfa"}) {
			t.Errorf("refreshed %s token amr %v", name, got)
		}
	}
	// The session counts as signed in with the second factor, so there is no new question.
	_ = codeOf(t, f.get(t, "acme", valid(), withCookie(cookie)))
	_ = codeOf(t, f.get(t, "acme", valid("prompt", "none"), withCookie(cookie)))
}

func anyStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, s := range list {
		out = append(out, s.(string))
	}
	return out
}

func TestSignInWithoutAFactorStaysPassword(t *testing.T) {
	f := newAuthFixture(t)
	done := f.password(t, valid("scope", "openid", "code_challenge", pkce, "code_challenge_method", "S256"))
	back := done.location(t)
	if !strings.HasPrefix(back.String(), callback+"?code=") {
		t.Fatalf("%d %s", done.StatusCode, back)
	}
	tok := f.exchange(t, "acme", "web", f.secrets["acme/web"], codeForm(back.Query().Get("code")))
	if got := claimsOf(t, tok.body["id_token"].(string))["amr"]; !slices.Equal(anyStrings(got), []string{"pwd"}) {
		t.Errorf("amr %v", got)
	}
}

// A session from before the factor, or before the policy, is not enough any more.
func TestOldSessionAsksForASecondFactor(t *testing.T) {
	setups := map[string]func(f *authFixture, t *testing.T){
		"a factor was added":    func(f *authFixture, t *testing.T) { f.withFactor(t) },
		"the policy requires":   func(f *authFixture, t *testing.T) { f.policy(t, "required") },
		"required and a factor": func(f *authFixture, t *testing.T) { f.policy(t, "required"); f.withFactor(t) },
	}
	for name, setup := range setups {
		t.Run(name, func(t *testing.T) {
			f := newAuthFixture(t)
			cookie, s := f.session(t, "acme", f.ada)
			// The session is fine as long as nothing is asked.
			_ = codeOf(t, f.get(t, "acme", valid(), withCookie(cookie)))
			setup(f, t)

			res := f.get(t, "acme", valid(), withCookie(cookie))
			if loc := res.location(t); loc.Path != "/t/acme/login" || codeOrEmpty(res) != "" {
				t.Fatalf("a password-only session passes: %s", loc)
			}
			none := f.get(t, "acme", valid("prompt", "none"), withCookie(cookie))
			wantError(t, none, "login_required")
			if !strings.Contains(none.location(t).Query().Get("error_description"), "second factor") {
				t.Errorf("description %q", none.location(t).Query().Get("error_description"))
			}

			// The same session, with the second factor, is enough.
			if _, err := f.sso.SetAMR(context.Background(), "acme", s.ID, []string{"pwd", "otp", "mfa"}); err != nil {
				t.Fatal(err)
			}
			_ = codeOf(t, f.get(t, "acme", valid(), withCookie(cookie)))
			_ = codeOf(t, f.get(t, "acme", valid("prompt", "none"), withCookie(cookie)))
		})
	}
}

func codeOrEmpty(res reply) string {
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		return ""
	}
	return u.Query().Get("code")
}

func TestPolicyOptionalLeavesAPasswordSession(t *testing.T) {
	f := newAuthFixture(t)
	f.policy(t, "optional")
	cookie, _ := f.session(t, "acme", f.ada)
	_ = codeOf(t, f.get(t, "acme", valid("prompt", "none"), withCookie(cookie)))
}

func TestPromptLoginAndMaxAgeAskTheSecondFactorAgain(t *testing.T) {
	f := newAuthFixture(t)
	secret := f.withFactor(t)
	cookie, s := f.session(t, "acme", f.ada)
	if _, err := f.sso.SetAMR(context.Background(), "acme", s.ID, []string{"pwd", "otp", "mfa"}); err != nil {
		t.Fatal(err)
	}
	for i, c := range []struct {
		name string
		q    url.Values
	}{{"prompt=login", valid("prompt", "login")}, {"max_age=0", valid("max_age", "0")}} {
		step := stepOf(t, f.password(t, c.q, cookie))
		done := f.code(t, step, totpCode(t, secret, i)) // a code works once
		if !strings.HasPrefix(done.location(t).String(), callback+"?code=") || ssoCookie(done) == nil {
			t.Errorf("%s: %d %s", c.name, done.StatusCode, done.Header.Get("Location"))
		}
	}
}

func TestSetUpAtSignInInTheBrowserFlow(t *testing.T) {
	f := newAuthFixture(t)
	f.policy(t, "required")
	step := stepOf(t, f.password(t, valid("code_challenge", pkce, "code_challenge_method", "S256")))
	if asked := f.page(t, step); !strings.Contains(asked.body, `name="enrolment_code"`) || strings.Contains(asked.body, `value="setup"`) {
		t.Fatalf("the password alone leads to the set-up:\n%s", asked.body)
	}
	shown := f.prove(t, step)
	form := formOf(t, shown.body)
	form.Set("action", "setup")
	u, _ := url.Parse(step.path)
	req, _ := http.NewRequest(http.MethodPost, f.url+u.Path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sameSite(req)
	for _, c := range step.cookies {
		req.AddCookie(c)
	}
	setup := send(t, req)
	if setup.StatusCode != http.StatusOK || !strings.Contains(setup.Header.Get("Content-Security-Policy"), "img-src data:") {
		t.Fatalf("%d", setup.StatusCode)
	}
	m := secretOnPage.FindStringSubmatch(setup.body)
	if m == nil {
		t.Fatalf("no key:\n%s", setup.body)
	}
	secret := strings.ReplaceAll(m[1], " ", "")
	if f.ssoCount(t) != 0 {
		t.Fatal("a session before the code")
	}
	form = formOf(t, setup.body)
	form.Set("code", totpCode(t, secret, 0))
	req, _ = http.NewRequest(http.MethodPost, f.url+u.Path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sameSite(req)
	for _, c := range step.cookies {
		req.AddCookie(c)
	}
	shown2 := send(t, req)
	// The recovery codes of the new factor come first, once, before any session.
	if shown2.StatusCode != http.StatusOK || !strings.Contains(shown2.body, "Save your recovery codes") || shown2.Header.Get("Cache-Control") != "no-store" || f.ssoCount(t) != 0 {
		t.Fatalf("%d\n%s", shown2.StatusCode, shown2.body)
	}
	form = formOf(t, shown2.body)
	req, _ = http.NewRequest(http.MethodPost, f.url+u.Path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sameSite(req)
	for _, c := range step.cookies {
		req.AddCookie(c)
	}
	done := send(t, req)
	if !strings.HasPrefix(done.location(t).String(), callback+"?code=") || ssoCookie(done) == nil || !slices.Equal(f.ssoAMR(t), []string{"pwd", "otp", "mfa"}) {
		t.Fatalf("%d %s %v", done.StatusCode, done.Header.Get("Location"), f.ssoAMR(t))
	}
}

func TestCustomLoginURLAsksForTheSecondFactor(t *testing.T) {
	f := newAuthFixture(t)
	secret := f.withFactor(t)
	s := f.start(t, custom("state", "xyz", "code_challenge", pkce, "code_challenge_method", "S256"))
	to := f.redirectTo(t, f.accept(t, s.challenge, f.ada))
	res := f.follow(t, to, s.cookie)
	step := stepOf(t, res)
	if f.ssoCount(t) != 0 {
		t.Fatal("a single sign-on session before the second factor")
	}
	// The step belongs to the browser that opened the challenge.
	if wrong := f.page(t, secondStep{path: step.path}); wrong.StatusCode != http.StatusBadRequest {
		t.Errorf("another browser: %d", wrong.StatusCode)
	}
	if bad := f.code(t, step, "000000"); bad.StatusCode != http.StatusUnauthorized || bad.Header.Get("Location") != "" {
		t.Fatalf("wrong code: %d", bad.StatusCode)
	}
	done := f.code(t, step, totpCode(t, secret, 0))
	loc := done.location(t)
	if !strings.HasPrefix(loc.String(), callback+"?") || loc.Query().Get("code") == "" || loc.Query().Get("state") != "xyz" || ssoCookie(done) == nil {
		t.Fatalf("%d %s", done.StatusCode, loc)
	}
	if !slices.Equal(f.ssoAMR(t), []string{"pwd", "otp", "mfa"}) {
		t.Errorf("amr %v", f.ssoAMR(t))
	}
	tok := f.exchange(t, "acme", "custom", f.secrets["acme/custom"], codeForm(loc.Query().Get("code")))
	if tok.status != http.StatusOK {
		t.Fatalf("%d %v", tok.status, tok.body)
	}
	if got := claimsOf(t, tok.body["id_token"].(string))["amr"]; !slices.Equal(anyStrings(got), []string{"pwd", "otp", "mfa"}) {
		t.Errorf("amr %v", got)
	}
	// The verifier was used up by the redirect, and the step by the code.
	if again := f.page(t, step); again.StatusCode != http.StatusBadRequest || strings.Contains(again.body, "<form") {
		t.Errorf("second use: %d", again.StatusCode)
	}
}

func TestCustomLoginURLWithoutAFactorStaysPassword(t *testing.T) {
	f := newAuthFixture(t)
	s := f.start(t, custom("code_challenge", pkce, "code_challenge_method", "S256"))
	done := f.follow(t, f.redirectTo(t, f.accept(t, s.challenge, f.ada)), s.cookie)
	if ssoCookie(done) == nil || !strings.HasPrefix(done.location(t).String(), callback+"?code=") || !slices.Equal(f.ssoAMR(t), []string{"pwd"}) {
		t.Fatalf("%d %s %v", done.StatusCode, done.Header.Get("Location"), f.ssoAMR(t))
	}
}

func TestCustomLoginURLSetUpWhenRequired(t *testing.T) {
	f := newAuthFixture(t)
	f.policy(t, "required")
	s := f.start(t, custom())
	step := stepOf(t, f.follow(t, f.redirectTo(t, f.accept(t, s.challenge, f.ada)), s.cookie))
	if asked := f.page(t, step); strings.Contains(asked.body, `value="setup"`) || !strings.Contains(asked.body, `name="enrolment_code"`) {
		t.Fatalf("the application's accept call leads to the set-up:\n%s", asked.body)
	}
	page := f.prove(t, step)
	if !strings.Contains(page.body, `name="action" value="setup"`) || f.ssoCount(t) != 0 {
		t.Fatalf("%d\n%s", page.StatusCode, page.body)
	}
}

// The application may lose its right while the user types the code.
func TestCustomLoginURLChecksTheClientAgainAfterTheCode(t *testing.T) {
	f := newAuthFixture(t)
	secret := f.withFactor(t)
	s := f.start(t, custom("state", "xyz", "code_challenge", pkce, "code_challenge_method", "S256"))
	step := stepOf(t, f.follow(t, f.redirectTo(t, f.accept(t, s.challenge, f.ada)), s.cookie))
	if _, err := f.pool.Exec(context.Background(), `UPDATE clients SET disabled = true WHERE tenant_id = 'acme' AND id = 'web'`); err != nil {
		t.Fatal(err)
	}
	done := f.code(t, step, totpCode(t, secret, 0))
	loc := done.location(t)
	if loc.Query().Get("error") != "access_denied" || loc.Query().Get("code") != "" || ssoCookie(done) != nil || f.ssoCount(t) != 0 {
		t.Errorf("%d %s", done.StatusCode, loc)
	}
}

func TestBrowserSignInRequestGoneAfterTheCode(t *testing.T) {
	f := newAuthFixture(t)
	secret := f.withFactor(t)
	step := stepOf(t, f.password(t, valid("code_challenge", pkce, "code_challenge_method", "S256")))
	if _, err := f.pool.Exec(context.Background(), `DELETE FROM login_requests`); err != nil {
		t.Fatal(err)
	}
	done := f.code(t, step, totpCode(t, secret, 0))
	if done.StatusCode != http.StatusBadRequest || done.Header.Get("Location") != "" || ssoCookie(done) != nil || f.ssoCount(t) != 0 {
		t.Errorf("%d", done.StatusCode)
	}
}

// from sets the end user that a request seems to come from, as a proxy that the
// server trusts would.
func from(ip, agent string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("X-Forwarded-For", ip)
		r.Header.Set("User-Agent", agent)
	}
}

const stepUpAgent = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"

func TestStepUpAsksForTheSecondFactorFromAnUnseenNetwork(t *testing.T) {
	f := newAuthFixture(t)
	f.withFactor(t)
	f.setSuspicious(t, "step_up")
	cookie, s := f.session(t, "acme", f.ada)
	if _, err := f.sso.SetAMR(context.Background(), "acme", s.ID, []string{"pwd", "otp", "mfa"}); err != nil {
		t.Fatal(err)
	}
	// Reused from the network that signed in: fine, also from the same /24.
	home := func(ip string) func(*http.Request) {
		return func(r *http.Request) { withCookie(cookie)(r); from(ip, stepUpAgent)(r) }
	}
	// The history comes from the sign-in that made the session.
	ctx := suspicious.WithClient(context.Background(), suspicious.ParseClient("203.0.113.5", stepUpAgent))
	f.watch.SignedIn(ctx, "acme", f.ada.ID, []string{"pwd", "otp", "mfa"})
	_ = codeOf(t, f.get(t, "acme", valid(), home("203.0.113.77")))
	// From elsewhere the session is not reused: the user signs in again.
	res := f.get(t, "acme", valid(), home("198.51.100.8"))
	if loc := res.location(t); loc.Path != "/t/acme/login" || codeOrEmpty(res) != "" {
		t.Fatalf("a session was reused from an unseen network: %s", loc)
	}
	none := f.get(t, "acme", valid("prompt", "none"), home("198.51.100.8"))
	wantError(t, none, "login_required")
	if !strings.Contains(none.location(t).Query().Get("error_description"), "second factor") {
		t.Errorf("description %q", none.location(t).Query().Get("error_description"))
	}
	// Another browser on the same network counts as unseen too.
	other := func(r *http.Request) {
		withCookie(cookie)(r)
		from("203.0.113.5", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36")(r)
	}
	if loc := f.get(t, "acme", valid(), other).location(t); loc.Path != "/t/acme/login" {
		t.Errorf("another browser: %s", loc)
	}
	// The question changed nothing that is stored.
	if n := f.contexts(t); n != 1 {
		t.Errorf("%d contexts", n)
	}
	// Notify does not ask, and neither does a session without a request context.
	f.setSuspicious(t, "notify")
	_ = codeOf(t, f.get(t, "acme", valid(), home("198.51.100.8")))
}

// A user without a factor has nothing to give: step_up leaves the session alone.
func TestStepUpLeavesAUserWithoutAFactor(t *testing.T) {
	f := newAuthFixture(t)
	f.setSuspicious(t, "step_up")
	cookie, s := f.session(t, "acme", f.ada)
	if _, err := f.sso.SetAMR(context.Background(), "acme", s.ID, []string{"pwd", "mfa"}); err != nil {
		t.Fatal(err)
	}
	f.watch.SignedIn(suspicious.WithClient(context.Background(), suspicious.ParseClient("203.0.113.5", stepUpAgent)), "acme", f.ada.ID, nil)
	_ = codeOf(t, f.get(t, "acme", valid(), withCookie(cookie), from("198.51.100.8", stepUpAgent)))
}

func (f *authFixture) setSuspicious(t *testing.T, mode string) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), "UPDATE tenants SET suspicious_sign_in = $1 WHERE id = 'acme'", mode); err != nil {
		t.Fatal(err)
	}
}

func (f *authFixture) contexts(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), "SELECT count(*) FROM sign_in_contexts").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
