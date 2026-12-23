package login_test

import (
	"context"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/sso"
)

// browser signs ada in to the single sign-on session of the browser, as a sign-in
// page does, and returns its cookie.
func (f *fixture) browser(t *testing.T) *http.Cookie {
	t.Helper()
	w := httptest.NewRecorder()
	if _, err := f.sso.Establish(context.Background(), w, "acme", f.ada.ID); err != nil {
		t.Fatal(err)
	}
	return w.Result().Cookies()[0]
}

func (f *fixture) accountPage(t *testing.T, cookie *http.Cookie) response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.url+"/t/acme/account/mfa", nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	return send(t, req)
}

func (f *fixture) accountPost(t *testing.T, cookie *http.Cookie, form url.Values, mods ...func(*http.Request)) response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.url+"/t/acme/account/mfa", strings.NewReader(form.Encode()))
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

// accountForm returns the hidden fields of the form on the page.
func accountForm(t *testing.T, body string) url.Values {
	t.Helper()
	v := url.Values{}
	for _, m := range hidden.FindAllStringSubmatch(body, -1) {
		v.Set(m[1], html.UnescapeString(m[2]))
	}
	if v.Get("csrf") == "" {
		t.Fatalf("the page has no csrf field:\n%s", body)
	}
	return v
}

func TestAccountPageNeedsASession(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "optional")
	for name, cookie := range map[string]*http.Cookie{"no cookie": nil, "unknown session": {Name: "__Secure-tugra_sso", Value: strings.Repeat("A", 43)}} {
		res := f.accountPage(t, cookie)
		if res.StatusCode != http.StatusUnauthorized || strings.Contains(res.body, "<form") {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
		post := f.accountPost(t, cookie, url.Values{"action": {"setup"}, "password": {password}, "csrf": {"x"}})
		if post.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: post %d", name, post.StatusCode)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM totp_factors`); n != 0 {
		t.Errorf("%d factors", n)
	}
}

func TestAccountPageWhenThePolicyIsOff(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	res := f.accountPage(t, cookie)
	if res.StatusCode != http.StatusOK || !strings.Contains(res.body, "does not offer") || strings.Contains(res.body, "<form") {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	// The form of another state is refused, also with a valid token.
	f.policy(t, "optional")
	form := accountForm(t, f.accountPage(t, cookie).body)
	f.policy(t, "off")
	form.Set("action", "setup")
	form.Set("password", password)
	if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusConflict || strings.Contains(res.body, "<img") {
		t.Errorf("set-up under off: %d", res.StatusCode)
	}
}

func TestAccountPageSetsUpAndRemovesAFactor(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "optional")
	cookie := f.browser(t)

	shown := f.accountPage(t, cookie)
	if shown.StatusCode != http.StatusOK || !strings.Contains(shown.body, `name="action" value="setup"`) || !strings.Contains(shown.body, `<label for="password">`) ||
		!strings.Contains(shown.body, `autocomplete="current-password"`) || shown.Header.Get("Cache-Control") != "no-store" || shown.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("%d\n%s", shown.StatusCode, shown.body)
	}
	form := accountForm(t, shown.body)

	// A password is needed, besides the session.
	form.Set("password", "wrong password here")
	if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.body, `role="alert"`) || strings.Contains(res.body, "<img") {
		t.Fatalf("wrong password: %d", res.StatusCode)
	}
	if n := f.count(t, `SELECT count(*) FROM totp_factors`); n != 0 {
		t.Fatalf("a wrong password made a factor")
	}
	if got := f.auditOf(t, "user.mfa_enroll", audit.Failure); len(got) != 1 || got[0].Details["reason"] != "invalid_credentials" || got[0].Details["via"] != "account" {
		t.Errorf("audit %+v", got)
	}
	form.Set("password", "")
	if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("no password: %d", res.StatusCode)
	}

	form.Set("password", password)
	setup := f.accountPost(t, cookie, form)
	if setup.StatusCode != http.StatusOK || !strings.Contains(setup.Header.Get("Content-Security-Policy"), "img-src data:") || !strings.Contains(setup.body, "<img") {
		t.Fatalf("set-up: %d\n%s", setup.StatusCode, setup.body)
	}
	secret := keyOf(t, setup.body)
	confirm := accountForm(t, setup.body)
	confirm.Set("action", "confirm")

	confirm.Set("code", "000000")
	bad := f.accountPost(t, cookie, confirm)
	if bad.StatusCode != http.StatusUnauthorized || keyOf(t, bad.body) == secret {
		t.Fatalf("wrong code: %d", bad.StatusCode)
	}
	secret = keyOf(t, bad.body)
	confirm = accountForm(t, bad.body)
	confirm.Set("action", "confirm")
	confirm.Set("code", totpCode(t, secret, 0))
	done := f.accountPost(t, cookie, confirm)
	if done.StatusCode != http.StatusOK || !strings.Contains(done.body, "The second factor is on.") || !strings.Contains(done.body, `value="remove"`) {
		t.Fatalf("confirm: %d\n%s", done.StatusCode, done.body)
	}
	if ok, _ := f.factors.Confirmed(context.Background(), "acme", f.ada.ID); !ok {
		t.Fatal("the factor is not confirmed")
	}
	// The session now counts as signed in with the second factor.
	var amr string
	if err := f.pool.QueryRow(context.Background(), `SELECT array_to_string(amr, ',') FROM sso_sessions`).Scan(&amr); err != nil || amr != "pwd,otp,mfa" {
		t.Errorf("amr %q %v", amr, err)
	}
	if got := f.auditOf(t, "user.mfa_enroll", audit.Success); len(got) != 1 || got[0].Details["via"] != "account" {
		t.Errorf("audit %+v", got)
	}

	// Removal needs the password and a code.
	remove := accountForm(t, done.body)
	remove.Set("action", "remove")
	for name, v := range map[string][2]string{
		"wrong password": {"wrong password here", totpCode(t, secret, 1)},
		"wrong code":     {password, "000000"},
		"no code":        {password, ""},
	} {
		remove.Set("password", v[0])
		remove.Set("code", v[1])
		if res := f.accountPost(t, cookie, remove); res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	if ok, _ := f.factors.Confirmed(context.Background(), "acme", f.ada.ID); !ok {
		t.Fatal("the factor was removed by a wrong request")
	}
	remove.Set("password", password)
	remove.Set("code", totpCode(t, secret, 1))
	gone := f.accountPost(t, cookie, remove)
	if gone.StatusCode != http.StatusOK || !strings.Contains(gone.body, "is removed") {
		t.Fatalf("remove: %d\n%s", gone.StatusCode, gone.body)
	}
	if ok, _ := f.factors.Confirmed(context.Background(), "acme", f.ada.ID); ok {
		t.Error("the factor is still there")
	}
	if got := f.auditOf(t, "user.mfa_remove", audit.Success); len(got) != 1 {
		t.Errorf("audit %+v", got)
	}
}

func TestAccountPageDoesNotRemoveWhatTheTenantRequires(t *testing.T) {
	f := newFixture(t)
	secret := f.withFactor(t)
	cookie := f.browser(t)
	f.policy(t, "optional")
	form := accountForm(t, f.accountPage(t, cookie).body)
	f.policy(t, "required")
	if page := f.accountPage(t, cookie); !strings.Contains(page.body, "requires it") || strings.Contains(page.body, `value="remove"`) {
		t.Errorf("page under required:\n%s", page.body)
	}
	form.Set("action", "remove")
	form.Set("password", password)
	form.Set("code", totpCode(t, secret, 0))
	if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusConflict {
		t.Errorf("remove under required: %d", res.StatusCode)
	}
	if ok, _ := f.factors.Confirmed(context.Background(), "acme", f.ada.ID); !ok {
		t.Error("a required factor was removed")
	}
}

func TestAccountFormsAreChecked(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "optional")
	cookie, other := f.browser(t), f.browser(t)
	form := accountForm(t, f.accountPage(t, cookie).body)
	form.Set("action", "setup")
	form.Set("password", password)
	for name, check := range map[string]func() response{
		"no token": func() response {
			return f.accountPost(t, cookie, url.Values{"action": {"setup"}, "password": {password}})
		},
		"token of another session": func() response { return f.accountPost(t, other, form) },
		"another origin": func() response {
			return f.accountPost(t, cookie, form, func(r *http.Request) {
				r.Header.Set("Origin", "https://evil.example.com")
				r.Header.Del("Sec-Fetch-Site")
			})
		},
		"cross-site": func() response {
			return f.accountPost(t, cookie, form, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") })
		},
		"no origin": func() response {
			return f.accountPost(t, cookie, form, func(r *http.Request) { r.Header.Del("Origin"); r.Header.Del("Sec-Fetch-Site") })
		},
		"unknown action": func() response {
			v := url.Values{"csrf": form["csrf"], "action": {"delete"}}
			return f.accountPost(t, cookie, v)
		},
	} {
		if res := check(); res.StatusCode != http.StatusForbidden && res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM totp_factors`); n != 0 {
		t.Errorf("a refused form made a factor")
	}
}

// A second step meets a change that happened while the page was open.
func TestSecondStepAfterTheFactorChanged(t *testing.T) {
	t.Run("the factor is removed", func(t *testing.T) {
		f := newFixture(t)
		secret := f.withFactor(t)
		s := f.password(t)
		form := pageFields(t, f.showStep(t, s).body)
		form.Set("code", totpCode(t, secret, 0))
		if _, err := f.pool.Exec(context.Background(), `DELETE FROM totp_factors`); err != nil {
			t.Fatal(err)
		}
		if res := f.submit(t, s, form); res.StatusCode != http.StatusBadRequest || len(f.completed()) != 0 {
			t.Errorf("%d", res.StatusCode)
		}
	})
	t.Run("the set-up is gone", func(t *testing.T) {
		f := newFixture(t)
		f.policy(t, "required")
		s := f.password(t)
		f.prove(t, s, f.adminCode(t))
		form := pageFields(t, f.showStep(t, s).body)
		form.Set("action", "setup")
		setup := f.submit(t, s, form)
		secret := keyOf(t, setup.body)
		if _, err := f.pool.Exec(context.Background(), `DELETE FROM totp_factors`); err != nil {
			t.Fatal(err)
		}
		form = pageFields(t, setup.body)
		form.Set("code", totpCode(t, secret, 0))
		res := f.submit(t, s, form)
		if res.StatusCode != http.StatusOK || !strings.Contains(res.body, "has expired") || keyOf(t, res.body) == secret || len(f.completed()) != 0 {
			t.Errorf("%d\n%s", res.StatusCode, res.body)
		}
	})
	t.Run("the user got a factor", func(t *testing.T) {
		f := newFixture(t)
		f.policy(t, "required")
		s := f.password(t)
		f.prove(t, s, f.adminCode(t))
		form := pageFields(t, f.showStep(t, s).body)
		form.Set("action", "setup")
		setup := f.submit(t, s, form)
		secret := keyOf(t, setup.body)
		if _, err := f.pool.Exec(context.Background(), `DELETE FROM totp_factors`); err != nil {
			t.Fatal(err)
		}
		other := f.withFactor(t)
		_ = other
		form = pageFields(t, setup.body)
		form.Set("code", totpCode(t, secret, 0))
		if res := f.submit(t, s, form); res.StatusCode != http.StatusBadRequest || len(f.completed()) != 0 {
			t.Errorf("%d", res.StatusCode)
		}
	})
}

func TestAccountPageEdgeCases(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "optional")
	cookie := f.browser(t)
	form := accountForm(t, f.accountPage(t, cookie).body)

	// Without a factor there is nothing to confirm or remove.
	for _, action := range []string{"confirm", "remove"} {
		v := url.Values{"csrf": form["csrf"], "action": {action}, "password": {password}, "code": {"123456"}}
		if res := f.accountPost(t, cookie, v); res.StatusCode != http.StatusConflict && res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s without a factor: %d", action, res.StatusCode)
		}
	}
	// A confirm without a set-up makes a new key.
	v := url.Values{"csrf": form["csrf"], "action": {"confirm"}, "code": {"123456"}}
	if res := f.accountPost(t, cookie, v); res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.body, "A new key was made") {
		t.Errorf("confirm without a set-up: %d", res.StatusCode)
	}

	// Too many wrong codes lock the confirm, with the right code too.
	secret := f.enrol(t)
	for range 4 {
		v.Set("code", "000000")
		f.accountPost(t, cookie, v)
	}
	v.Set("code", totpCode(t, secret, 0))
	if res := f.accountPost(t, cookie, v); res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" {
		t.Errorf("after wrong codes: %d", res.StatusCode)
	}
	if got := f.auditOf(t, "user.mfa_enroll", audit.Failure); len(got) == 0 || got[len(got)-1].Details["reason"] != "rate_limited" {
		t.Errorf("audit %+v", got)
	}
}

// enrol sets up a factor that is not confirmed yet, and returns its secret.
func (f *fixture) enrol(t *testing.T) string {
	t.Helper()
	e, err := f.factors.Enroll(context.Background(), "acme", f.ada.ID, "Acme", "ada@acme.com")
	if err != nil {
		t.Fatal(err)
	}
	return e.Secret
}

func TestAccountRemoveIsLimited(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "optional")
	secret := f.withFactor(t)
	cookie := f.browser(t)
	remove := accountForm(t, f.accountPage(t, cookie).body)
	remove.Set("action", "remove")
	remove.Set("password", password)
	remove.Set("code", "000000")
	for range 5 {
		if res := f.accountPost(t, cookie, remove); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong code: %d", res.StatusCode)
		}
	}
	remove.Set("code", totpCode(t, secret, 0))
	if res := f.accountPost(t, cookie, remove); res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" {
		t.Errorf("after wrong codes: %d", res.StatusCode)
	}
	if ok, _ := f.factors.Confirmed(context.Background(), "acme", f.ada.ID); !ok {
		t.Error("the factor was removed")
	}
}

func TestSecondFactorPagesWithoutADatabase(t *testing.T) {
	f := newFixture(t)
	closed := newPool(t)
	closed.Close()
	closedSSO, err := sso.NewService(closed, publicURL)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewJSONHandler(&syncBuffer{}, nil))
	key := [][]byte{[]byte("0123456789abcdef0123456789abcdef")}
	account := login.NewAccount(login.AccountOptions{Pool: closed, Factors: f.factors, Authenticator: f.auth, SSO: closedSSO, PublicURL: publicURL, CSRFKeys: key, Logger: logger})
	second := login.NewSecondFactor(login.SecondOptions{Pool: closed, Factors: f.factors, Steps: onetime.New(closed), SSO: closedSSO, PublicURL: publicURL, CSRFKeys: key, Logger: logger})

	cookie := f.browser(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/t/acme/account/mfa", nil)
	r.AddCookie(cookie)
	account.Show(w, r, "acme", publicURL+"/t/acme")
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "closed") {
		t.Errorf("account: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	second.Show(w, httptest.NewRequest(http.MethodGet, "/t/acme/login/mfa?step="+strings.Repeat("A", 43), nil), "acme", publicURL+"/t/acme")
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "closed") {
		t.Errorf("step: %d %s", w.Code, w.Body.String())
	}
}

// A user whose account is locked and who has a session sees why the password
// is refused, not a page that asks to sign in.
func TestAccountPageSaysThatTheAccountIsLocked(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "optional")
	cookie := f.browser(t)
	form := accountForm(t, f.accountPage(t, cookie).body)
	v := url.Values{"csrf": form["csrf"], "action": {"setup"}, "password": {"wrong password"}}
	for range 5 {
		if res := f.accountPost(t, cookie, v); res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.body, "The password is not right.") {
			t.Fatalf("wrong password: %d", res.StatusCode)
		}
	}
	v.Set("password", password)
	res := f.accountPost(t, cookie, v)
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" ||
		!strings.Contains(res.body, "Too many attempts") || strings.Contains(res.body, "Sign in first") {
		t.Errorf("locked: %d %q", res.StatusCode, res.body)
	}
}

// A session that came from Google or Apple stays one when its user sets up a
// second factor on the account page: the method is added, not replaced.
func TestAccountPageKeepsTheFederatedMethod(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "optional")
	cookie := f.browser(t)
	if _, err := f.pool.Exec(context.Background(), `UPDATE sso_sessions SET amr = '{fed}'`); err != nil {
		t.Fatal(err)
	}
	form := accountForm(t, f.accountPage(t, cookie).body)
	form.Set("password", password)
	setup := f.accountPost(t, cookie, form)
	confirm := accountForm(t, setup.body)
	confirm.Set("action", "confirm")
	confirm.Set("code", totpCode(t, keyOf(t, setup.body), 0))
	if done := f.accountPost(t, cookie, confirm); done.StatusCode != http.StatusOK {
		t.Fatalf("confirm: %d\n%s", done.StatusCode, done.body)
	}
	var amr string
	if err := f.pool.QueryRow(context.Background(), `SELECT array_to_string(amr, ',') FROM sso_sessions`).Scan(&amr); err != nil || amr != "fed,otp,mfa" {
		t.Errorf("amr %q %v", amr, err)
	}
}
