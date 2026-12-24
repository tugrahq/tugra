package login_test

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/totp/totptest"
)

// totpCode is the code of a secret that the app shows steps*30 seconds from
// now. A code works once, so a test that needs several takes later steps.
func totpCode(t *testing.T, secret string, steps int) string {
	t.Helper()
	return totptest.Code(t, secret, steps)
}

// withFactor gives ada a confirmed factor and returns its secret.
func (f *fixture) withFactor(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	e, err := f.factors.Enroll(ctx, "acme", f.ada.ID, "Acme", "ada@acme.com")
	if err != nil {
		t.Fatal(err)
	}
	// The code of the step before now: later steps stay free for the test.
	if err := f.factors.Confirm(ctx, "acme", f.ada.ID, totpCode(t, e.Secret, -1)); err != nil {
		t.Fatal(err)
	}
	return e.Secret
}

func (f *fixture) policy(t *testing.T, policy string) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), `UPDATE tenants SET mfa_policy = $1 WHERE id = 'acme'`, policy); err != nil {
		t.Fatal(err)
	}
}

// step is where a password that was right sent the browser.
type step struct {
	path    string
	id      string
	cookies []*http.Cookie
}

// password signs in with the password and returns the step it leads to, and
// fails the test if it leads anywhere else.
func (f *fixture) password(t *testing.T) step {
	t.Helper()
	before := len(f.completed())
	id := f.request(t, "acme", "")
	res := f.post(t, "acme", f.form(t, "acme", id, "ada@acme.com", password))
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d\n%s", res.StatusCode, res.body)
	}
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil || loc.Path != "/t/acme/login/mfa" || loc.Query().Get("step") == "" {
		t.Fatalf("redirect %q", res.Header.Get("Location"))
	}
	if ssoCookie(res) != nil {
		t.Error("a single sign-on cookie before the second factor")
	}
	if len(f.completed()) != before {
		t.Error("the request went on before the second factor")
	}
	return step{path: loc.Path, id: loc.Query().Get("step"), cookies: res.Cookies()}
}

func (f *fixture) showStep(t *testing.T, s step, mods ...func(*http.Request)) response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.url+s.path+"?step="+url.QueryEscape(s.id), nil)
	for _, c := range s.cookies {
		req.AddCookie(c)
	}
	for _, m := range mods {
		m(req)
	}
	return send(t, req)
}

// submit sends the form of the step page like a browser.
func (f *fixture) submit(t *testing.T, s step, form url.Values, mods ...func(*http.Request)) response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.url+s.path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, c := range s.cookies {
		req.AddCookie(c)
	}
	for _, m := range mods {
		m(req)
	}
	return send(t, req)
}

// afterCodes goes on from the page that shows the recovery codes of a factor
// that was just set up, which comes before the end of the sign-in.
func (f *fixture) afterCodes(t *testing.T, s step, shown response) response {
	t.Helper()
	if shown.StatusCode != http.StatusOK || !strings.Contains(shown.body, "Save your recovery codes") {
		return shown
	}
	return f.submit(t, s, pageFields(t, shown.body))
}

func pageFields(t *testing.T, body string) url.Values {
	t.Helper()
	v := url.Values{}
	for _, m := range hidden.FindAllStringSubmatch(body, -1) {
		v.Set(m[1], html.UnescapeString(m[2]))
	}
	if v.Get("step") == "" || v.Get("csrf") == "" {
		t.Fatalf("the page has no step or csrf field:\n%s", body)
	}
	return v
}

var keyOnPage = regexp.MustCompile(`<span class="secret">([A-Z2-7 ]+)</span>`)

func keyOf(t *testing.T, body string) string {
	t.Helper()
	m := keyOnPage.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no key on the page:\n%s", body)
	}
	return strings.ReplaceAll(m[1], " ", "")
}

func (f *fixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *fixture) auditOf(t *testing.T, action, outcome string) []audit.Stored {
	t.Helper()
	var out []audit.Stored
	for _, e := range f.events(t, "acme") {
		if e.Action == action && e.Outcome == outcome {
			out = append(out, e)
		}
	}
	return out
}

func TestUserWithAFactorIsAskedForACode(t *testing.T) {
	f := newFixture(t)
	secret := f.withFactor(t) // the policy is off: a factor is asked for anyway
	s := f.password(t)

	// Nothing of the session exists until the code works.
	if n := f.count(t, `SELECT count(*) FROM sso_sessions`); n != 0 {
		t.Fatalf("%d single sign-on sessions", n)
	}
	var binding *http.Cookie
	for _, c := range s.cookies {
		if strings.HasPrefix(c.Name, "__Secure-tugra_login_") {
			binding = c
		}
	}
	if binding == nil || !binding.HttpOnly || !binding.Secure || binding.SameSite != http.SameSiteLaxMode || binding.Path != "/t/acme" {
		t.Fatalf("binding cookie %v", binding)
	}

	shown := f.showStep(t, s)
	if shown.StatusCode != http.StatusOK || shown.Header.Get("Cache-Control") != "no-store" || shown.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("%d %v", shown.StatusCode, shown.Header)
	}
	for _, want := range []string{
		`<form method="post" action="mfa">`, `<label for="code">`, `autocomplete="one-time-code"`, `inputmode="numeric"`, `<html lang="en">`,
	} {
		if !strings.Contains(shown.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if strings.Contains(shown.body, "<script") || strings.Contains(shown.Header.Get("Content-Security-Policy"), "script-src") {
		t.Error("the page uses script")
	}
	form := pageFields(t, shown.body)

	// A wrong code keeps the step and starts nothing.
	form.Set("code", "000000")
	if bad := f.submit(t, s, form); bad.StatusCode != http.StatusUnauthorized || !strings.Contains(bad.body, `role="alert"`) || bad.Header.Get("Location") != "" ||
		!strings.Contains(bad.body, `aria-describedby="error"`) {
		t.Fatalf("wrong code: %d\n%s", bad.StatusCode, bad.body)
	}
	if len(f.completed()) != 0 || f.count(t, `SELECT count(*) FROM sso_sessions`) != 0 {
		t.Fatal("a wrong code went on")
	}
	if got := f.auditOf(t, "user.mfa_verify", audit.Failure); len(got) != 1 || got[0].Details["reason"] != "invalid_code" || got[0].Actor.ID != directory.UUIDString(f.ada.ID) {
		t.Errorf("audit %+v", got)
	}

	form.Set("code", totpCode(t, secret, 0))
	done := f.submit(t, s, form)
	if done.StatusCode != http.StatusSeeOther || done.Header.Get("Location") != "https://app.example.com/callback" {
		t.Fatalf("right code: %d\n%s", done.StatusCode, done.body)
	}
	cookie := ssoCookie(done)
	if cookie == nil || !cookie.HttpOnly || !cookie.Secure {
		t.Fatalf("cookie %v", cookie)
	}
	completed := f.completed()
	if len(completed) != 1 || completed[0].User.ID != f.ada.ID || completed[0].Session.UserID != f.ada.ID {
		t.Fatalf("completed %+v", completed)
	}
	if got := strings.Join(completed[0].Session.AMR, ","); got != "pwd,otp,mfa" || !completed[0].Session.UsedSecondFactor() {
		t.Errorf("amr %q", got)
	}
	var stored string
	if err := f.pool.QueryRow(context.Background(), `SELECT array_to_string(amr, ',') FROM sso_sessions`).Scan(&stored); err != nil || stored != "pwd,otp,mfa" {
		t.Errorf("stored amr %q %v", stored, err)
	}
	if got := f.auditOf(t, "user.sign_in", audit.Success); len(got) != 1 || got[0].Details["via"] != "browser" {
		t.Errorf("audit %+v", got)
	}
	// The step is used up: the same form does not sign in twice.
	if again := f.submit(t, s, form); again.StatusCode != http.StatusBadRequest || again.Header.Get("Location") != "" || len(f.completed()) != 1 {
		t.Errorf("second use: %d", again.StatusCode)
	}
	// And the request is used up.
	if n := f.count(t, `SELECT count(*) FROM login_requests`); n != 0 {
		t.Errorf("%d requests left", n)
	}
}

func TestSecondStepIsBoundToTheBrowser(t *testing.T) {
	f := newFixture(t)
	secret := f.withFactor(t)
	s := f.password(t)
	form := pageFields(t, f.showStep(t, s).body)
	form.Set("code", totpCode(t, secret, 0))

	other := step{path: s.path, id: s.id} // another browser: no binding cookie
	if res := f.showStep(t, other); res.StatusCode != http.StatusBadRequest || strings.Contains(res.body, "<form") {
		t.Errorf("page without the cookie: %d", res.StatusCode)
	}
	if res := f.submit(t, other, form); res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" || ssoCookie(res) != nil {
		t.Errorf("code without the cookie: %d", res.StatusCode)
	}
	wrong := step{path: s.path, id: s.id, cookies: []*http.Cookie{{Name: s.cookies[0].Name, Value: strings.Repeat("A", 43)}}}
	if res := f.submit(t, wrong, form); res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
		t.Errorf("code with another cookie: %d", res.StatusCode)
	}
	// Neither spoiled the step, and the code was not used.
	if res := f.submit(t, s, form); res.StatusCode != http.StatusSeeOther {
		t.Errorf("the right browser: %d\n%s", res.StatusCode, res.body)
	}
}

func TestSecondStepFormsAreChecked(t *testing.T) {
	f := newFixture(t)
	secret := f.withFactor(t)
	s := f.password(t)
	form := pageFields(t, f.showStep(t, s).body)
	form.Set("code", totpCode(t, secret, 0))

	noCSRF := url.Values{"step": {s.id}, "code": form["code"]}
	otherStep := url.Values{"step": {strings.Repeat("A", 43)}, "csrf": form["csrf"], "code": form["code"]}
	for name, v := range map[string]url.Values{"no csrf": noCSRF, "csrf of another step": otherStep} {
		if res := f.submit(t, s, v); res.StatusCode != http.StatusForbidden && res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	for name, mod := range map[string]func(*http.Request){
		"another origin": func(r *http.Request) {
			r.Header.Set("Origin", "https://evil.example.com")
			r.Header.Del("Sec-Fetch-Site")
		},
		"cross-site": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"no origin":  func(r *http.Request) { r.Header.Del("Origin"); r.Header.Del("Sec-Fetch-Site") },
		"not a form": func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
	} {
		if res := f.submit(t, s, form, mod); res.StatusCode != http.StatusForbidden && res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	for name, id := range map[string]string{"empty": "", "garbage": "garbage", "unknown": strings.Repeat("A", 43)} {
		if res := f.showStep(t, step{path: s.path, id: id, cookies: s.cookies}); res.StatusCode != http.StatusBadRequest || strings.Contains(res.body, "<form") {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	if len(f.completed()) != 0 {
		t.Error("a refused form went on")
	}
	if res := f.submit(t, s, form); res.StatusCode != http.StatusSeeOther {
		t.Errorf("the right form: %d", res.StatusCode)
	}
}

func TestSecondStepLocksAfterFiveWrongCodes(t *testing.T) {
	f := newFixture(t)
	secret := f.withFactor(t)
	s := f.password(t)
	form := pageFields(t, f.showStep(t, s).body)
	form.Set("code", "111111")
	for i := range 5 {
		if res := f.submit(t, s, form); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, res.StatusCode)
		}
	}
	form.Set("code", totpCode(t, secret, 0))
	res := f.submit(t, s, form)
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" || res.Header.Get("Location") != "" || len(f.completed()) != 0 {
		t.Fatalf("after five wrong codes: %d %v", res.StatusCode, res.Header)
	}
	if got := f.auditOf(t, "user.mfa_verify", audit.Failure); len(got) != 6 || got[5].Details["reason"] != "rate_limited" {
		t.Errorf("audit: %d events", len(got))
	}
}

func TestSecondStepRefusesAUserWhoCannotSignInAnyMore(t *testing.T) {
	f := newFixture(t)
	secret := f.withFactor(t)
	s := f.password(t)
	form := pageFields(t, f.showStep(t, s).body)
	form.Set("code", totpCode(t, secret, 0))
	if _, err := f.pool.Exec(context.Background(), `UPDATE users SET state = 'suspended' WHERE id = $1`, f.ada.ID); err != nil {
		t.Fatal(err)
	}
	res := f.submit(t, s, form)
	if res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" || ssoCookie(res) != nil || len(f.completed()) != 0 {
		t.Errorf("a suspended user: %d", res.StatusCode)
	}
	if f.count(t, `SELECT count(*) FROM sso_sessions`) != 0 {
		t.Error("a session for a suspended user")
	}
}

func TestSecondStepEndsWithTheSessionsOfTheUser(t *testing.T) {
	f := newFixture(t)
	secret := f.withFactor(t)
	s := f.password(t)
	form := pageFields(t, f.showStep(t, s).body)
	form.Set("code", totpCode(t, secret, 0))
	// A reset, a password change or a suspension end the sessions of a user, and
	// with them the second steps that wait.
	if err := directory.SetPassword(context.Background(), f.pool, "acme", f.ada.ID, "another long password"); err != nil {
		t.Fatal(err)
	}
	if res := f.submit(t, s, form); res.StatusCode != http.StatusBadRequest || len(f.completed()) != 0 {
		t.Errorf("after a password change: %d", res.StatusCode)
	}
}

func TestSignInWithoutAFactorDoesNotAsk(t *testing.T) {
	f := newFixture(t)
	for _, policy := range []string{"off", "optional"} {
		f.policy(t, policy)
		id := f.request(t, "acme", "")
		res := f.post(t, "acme", f.form(t, "acme", id, "ada@acme.com", password))
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "https://app.example.com/callback" {
			t.Fatalf("%s: %d %q", policy, res.StatusCode, res.Header.Get("Location"))
		}
	}
	completed := f.completed()
	if len(completed) != 2 || strings.Join(completed[1].Session.AMR, ",") != "pwd" || completed[1].Session.UsedSecondFactor() {
		t.Errorf("completed %+v", completed)
	}
}

func TestSetUpAtSignIn(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	s := f.password(t)

	// The password is not enough: the page asks for a code first.
	asked := f.showStep(t, s)
	if asked.StatusCode != http.StatusOK || strings.Contains(asked.body, `value="setup"`) || !strings.Contains(asked.body, `name="enrolment_code"`) {
		t.Fatalf("%d\n%s", asked.StatusCode, asked.body)
	}
	form := pageFields(t, asked.body)
	form.Set("action", "setup")
	if res := f.submit(t, s, form); res.StatusCode != http.StatusUnauthorized || strings.Contains(res.body, `class="secret"`) || f.count(t, `SELECT count(*) FROM totp_factors`) != 0 {
		t.Fatalf("a set-up without a code: %d\n%s", res.StatusCode, res.body)
	}
	if got := f.auditOf(t, "user.mfa_enroll", audit.Failure); len(got) != 1 || got[0].Details["reason"] != "enrolment_code_required" {
		t.Errorf("audit %+v", got)
	}
	code := f.adminCode(t)
	if res := f.prove(t, s, "00000000"); res.StatusCode != http.StatusUnauthorized || strings.Contains(res.body, `value="setup"`) {
		t.Fatalf("a wrong code: %d\n%s", res.StatusCode, res.body)
	}
	shown := f.prove(t, s, code)
	if shown.StatusCode != http.StatusOK || !strings.Contains(shown.body, `name="action" value="setup"`) || strings.Contains(shown.body, "<img") {
		t.Fatalf("%d\n%s", shown.StatusCode, shown.body)
	}
	if n := f.count(t, `SELECT count(*) FROM totp_factors`); n != 0 {
		t.Fatalf("the page made a factor: %d", n)
	}
	// The page that follows the proof is the one that sets up.
	form = pageFields(t, shown.body)
	form.Set("action", "setup")
	setup := f.submit(t, s, form)
	if setup.StatusCode != http.StatusOK {
		t.Fatalf("%d\n%s", setup.StatusCode, setup.body)
	}
	secret := keyOf(t, setup.body)
	csp := setup.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "img-src data:") || strings.Contains(csp, "http") || strings.Contains(csp, "script-src") {
		t.Errorf("policy %q", csp)
	}
	if !strings.Contains(setup.body, `<img src="data:image/svg&#43;xml;base64,`) || !strings.Contains(setup.body, `alt="QR code`) ||
		!strings.Contains(setup.body, `<label for="code">`) || !strings.Contains(setup.body, `autocomplete="one-time-code"`) ||
		strings.Contains(setup.body, "<script") || setup.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("the set-up page:\n%s", setup.body)
	}
	// The secret is not in a URL, a cookie, a header or the log.
	for _, c := range setup.Cookies() {
		if strings.Contains(c.Value, secret) {
			t.Error("the secret is in a cookie")
		}
	}
	if strings.Contains(setup.Header.Get("Location"), secret) || strings.Contains(f.logs.String(), secret) {
		t.Error("the secret leaks")
	}

	// A wrong code makes a new key, and starts nothing.
	form = pageFields(t, setup.body)
	form.Set("code", "000000")
	bad := f.submit(t, s, form)
	if bad.StatusCode != http.StatusUnauthorized || !strings.Contains(bad.body, "A new key was made") || keyOf(t, bad.body) == secret || len(f.completed()) != 0 {
		t.Fatalf("wrong code: %d\n%s", bad.StatusCode, bad.body)
	}
	secret = keyOf(t, bad.body)
	form = pageFields(t, bad.body)
	form.Set("code", totpCode(t, secret, 0))
	done := f.afterCodes(t, s, f.submit(t, s, form))
	if done.StatusCode != http.StatusSeeOther || ssoCookie(done) == nil {
		t.Fatalf("right code: %d\n%s", done.StatusCode, done.body)
	}
	completed := f.completed()
	if len(completed) != 1 || strings.Join(completed[0].Session.AMR, ",") != "pwd,otp,mfa" {
		t.Fatalf("completed %+v", completed)
	}
	if ok, err := f.factors.Confirmed(context.Background(), "acme", f.ada.ID); err != nil || !ok {
		t.Errorf("confirmed %v %v", ok, err)
	}
	if got := f.auditOf(t, "user.mfa_enroll", audit.Success); len(got) != 1 || got[0].Details["via"] != "browser" {
		t.Errorf("audit %+v", got)
	}
	if got := f.auditOf(t, "user.mfa_enrol_proof", audit.Success); len(got) != 1 || got[0].Details["source"] != "admin" || got[0].Details["via"] != "browser" {
		t.Errorf("proof audit %+v", got)
	}
	if got := f.auditOf(t, "user.mfa_enrol_proof", audit.Failure); len(got) != 1 || got[0].Details["reason"] != "invalid_code" {
		t.Errorf("failed proof audit %+v", got)
	}
	if f.count(t, `SELECT count(*) FROM mfa_enrolment_codes`) != 0 || strings.Contains(f.logs.String(), code) {
		t.Error("the code is still stored, or in the log")
	}
	// The next sign-in asks for the code and does not offer a set-up.
	if again := f.password(t); f.showStep(t, again).StatusCode != http.StatusOK {
		t.Error("no code page")
	} else if strings.Contains(f.showStep(t, again).body, `value="setup"`) {
		t.Error("a set-up is offered to a user who has a factor")
	}
}

func TestSetUpAtSignInWithoutTheSetUpStep(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	s := f.password(t)
	f.prove(t, s, f.adminCode(t))
	form := pageFields(t, f.showStep(t, s).body)
	// A code without a set-up confirms nothing and starts nothing.
	form.Set("code", "123456")
	form.Set("action", "confirm")
	res := f.submit(t, s, form)
	if res.StatusCode != http.StatusOK || !strings.Contains(res.body, "has expired") || len(f.completed()) != 0 || f.count(t, `SELECT count(*) FROM sso_sessions`) != 0 {
		t.Errorf("%d", res.StatusCode)
	}
	// A user who got a factor meanwhile signs in again.
	f.withFactor(t)
	form.Set("action", "setup")
	if res := f.submit(t, s, form); res.StatusCode != http.StatusBadRequest {
		t.Errorf("a set-up for a user who has a factor: %d", res.StatusCode)
	}
}

func TestSecondStepIsUsedAtMostOnceByConcurrentForms(t *testing.T) {
	f := newFixture(t)
	secret := f.withFactor(t)
	s := f.password(t)
	form := pageFields(t, f.showStep(t, s).body)
	form.Set("code", totpCode(t, secret, 0))
	results := make(chan int, 4)
	for range 4 {
		go func() { results <- f.submit(t, s, form).StatusCode }()
	}
	redirects := 0
	for range 4 {
		if <-results == http.StatusSeeOther {
			redirects++
		}
	}
	if redirects != 1 || len(f.completed()) != 1 {
		t.Errorf("%d redirects, %d sign-ins", redirects, len(f.completed()))
	}
}

// adminCode issues an enrolment code of ada, as an administrator would.
func (f *fixture) adminCode(t *testing.T) string {
	t.Helper()
	code, err := f.kit.Store.Issue(context.Background(), "acme", f.ada.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// prove types the code on the proof page of the step and returns the page that
// follows, which is the one that offers the set-up.
func (f *fixture) prove(t *testing.T, s step, code string) response {
	t.Helper()
	form := pageFields(t, f.showStep(t, s).body)
	form.Set("action", "prove")
	form.Set("enrolment_code", code)
	return f.submit(t, s, form)
}
