package login_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
)

// act sends a form of the proof page of the step.
func (f *fixture) act(t *testing.T, s step, action string, extra ...string) response {
	t.Helper()
	form := pageFields(t, f.showStep(t, s).body)
	form.Set("action", action)
	for i := 0; i+1 < len(extra); i += 2 {
		form.Set(extra[i], extra[i+1])
	}
	return f.submit(t, s, form)
}

func (f *fixture) setUpFactors(t *testing.T) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM totp_factors`) + len(f.completed()) + f.count(t, `SELECT count(*) FROM sso_sessions`)
}

func TestPasswordAloneCannotSetUpTheFirstFactorInTheBrowser(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	s := f.password(t)
	for name, res := range map[string]response{
		"setup":   f.act(t, s, "setup"),
		"confirm": f.act(t, s, "confirm", "code", "123456"),
		"prove":   f.act(t, s, "prove", "enrolment_code", ""),
		"nothing": f.act(t, s, ""),
		"junk":    f.act(t, s, "prove", "enrolment_code", "not a code"),
	} {
		if res.StatusCode < 400 || strings.Contains(res.body, `class="secret"`) || ssoCookie(res) != nil {
			t.Errorf("%s: %d\n%s", name, res.StatusCode, res.body)
		}
	}
	if f.setUpFactors(t) != 0 {
		t.Fatal("a factor, a session or a continuation without a code")
	}
}

func TestEnrolmentCodeInTheBrowser(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	s := f.password(t)
	wrong := "00000000"
	code := f.adminCode(t)
	if code == wrong {
		wrong = "11111111"
	}
	// Five wrong tries end the code, also for the right one afterwards.
	for range 5 {
		if res := f.prove(t, s, wrong); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong code: %d", res.StatusCode)
		}
	}
	if res := f.prove(t, s, code); res.StatusCode != http.StatusUnauthorized || strings.Contains(res.body, `value="setup"`) {
		t.Fatalf("a discarded code: %d", res.StatusCode)
	}
	// A code with spaces and hyphens, as the user sees it, works.
	code = f.adminCode(t)
	spaced := code[:4] + " " + code[4:]
	if res := f.prove(t, s, spaced); res.StatusCode != http.StatusOK || !strings.Contains(res.body, `value="setup"`) {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
}

func TestEnrolmentProofIsOfOneBrowserStepOnly(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	first, second := f.password(t), f.password(t)
	f.prove(t, first, f.adminCode(t))
	// The other sign-in of the same user has no proof, nor does it get one from
	// the first.
	if res := f.act(t, second, "setup"); res.StatusCode != http.StatusUnauthorized || strings.Contains(res.body, `class="secret"`) {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	// Nor does a browser with the step of the first sign-in but not its cookie.
	stolen := step{path: first.path, id: first.id}
	stolenForm := pageFields(t, f.showStep(t, first).body)
	stolenForm.Set("action", "setup")
	if res := f.submit(t, stolen, stolenForm); res.StatusCode == http.StatusOK {
		t.Errorf("a step without its cookie: %d", res.StatusCode)
	}
	// The code is used up by the set-up that it allowed.
	form := pageFields(t, f.showStep(t, first).body)
	form.Set("action", "setup")
	setup := f.submit(t, first, form)
	secret := keyOf(t, setup.body)
	form = pageFields(t, setup.body)
	form.Set("code", totpCode(t, secret, 0))
	if done := f.afterCodes(t, first, f.submit(t, first, form)); done.StatusCode != http.StatusSeeOther {
		t.Fatalf("%d\n%s", done.StatusCode, done.body)
	}
	if f.count(t, `SELECT count(*) FROM mfa_enrolment_codes`) != 0 {
		t.Error("the code survived the set-up")
	}
}

func TestEnrolmentCodeByEmailInTheBrowser(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	s := f.password(t)
	unavailable := func(why string) {
		t.Helper()
		res := f.act(t, s, "send")
		if res.StatusCode != http.StatusConflict || !strings.Contains(res.body, "Ask an administrator") {
			t.Fatalf("%s: %d\n%s", why, res.StatusCode, res.body)
		}
	}
	f.kit.Configure(t)
	unavailable("an address that is not verified")
	if err := directory.MarkEmailVerified(context.Background(), f.pool, "acme", f.ada.ID); err != nil {
		t.Fatal(err)
	}
	if res := f.act(t, s, "send"); res.StatusCode != http.StatusOK || !strings.Contains(res.body, "A code was sent") {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	code := f.kit.Deliver(t)
	if code == "" || strings.Contains(f.logs.String(), code) {
		t.Fatalf("code %q", code)
	}
	if got := f.auditOf(t, "user.mfa_enrol_code_send", audit.Success); len(got) != 1 || got[0].Details["via"] != "browser" {
		t.Errorf("audit %+v", got)
	}
	if res := f.prove(t, s, code); res.StatusCode != http.StatusOK || !strings.Contains(res.body, `value="setup"`) {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	if got := f.auditOf(t, "user.mfa_enrol_proof", audit.Success); len(got) != 1 || got[0].Details["source"] != "email" {
		t.Errorf("audit %+v", got)
	}
}

func TestEnrolmentCodeByEmailIsLimitedInTheBrowser(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	f.kit.Configure(t)
	if err := directory.MarkEmailVerified(context.Background(), f.pool, "acme", f.ada.ID); err != nil {
		t.Fatal(err)
	}
	s := f.password(t)
	for range 3 {
		if res := f.act(t, s, "send"); res.StatusCode != http.StatusOK {
			t.Fatalf("%d", res.StatusCode)
		}
	}
	res := f.act(t, s, "send")
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" {
		t.Fatalf("%d", res.StatusCode)
	}
}

func TestEnrolmentProofExpires(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	s := f.password(t)
	code := f.adminCode(t)
	if _, err := f.pool.Exec(context.Background(), `UPDATE mfa_enrolment_codes SET expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if res := f.prove(t, s, code); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an expired code: %d", res.StatusCode)
	}
	code = f.adminCode(t)
	if res := f.prove(t, s, code); res.StatusCode != http.StatusOK {
		t.Fatalf("%d", res.StatusCode)
	}
	if _, err := f.pool.Exec(context.Background(), `UPDATE mfa_enrolment_codes SET expires_at = $1`, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if res := f.act(t, s, "setup"); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an expired proof: %d", res.StatusCode)
	}
}

func TestInvitationSetsUpTheFirstFactorWithoutACode(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	rec := httpRecorder()
	f.second.BeginEnrolment(rec, rec.request(), "acme", publicURL+"/t/acme", f.ada.ID)
	res := rec.result()
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(loc, "/t/acme/login/mfa?step=") {
		t.Fatalf("%d %q", res.StatusCode, loc)
	}
	s := step{path: "/t/acme/login/mfa", id: loc[strings.Index(loc, "step=")+5:], cookies: res.Cookies()}
	shown := f.showStep(t, s)
	if !strings.Contains(shown.body, `value="setup"`) || strings.Contains(shown.body, `name="enrolment_code"`) {
		t.Fatalf("%d\n%s", shown.StatusCode, shown.body)
	}
	form := pageFields(t, shown.body)
	form.Set("action", "setup")
	setup := f.submit(t, s, form)
	form = pageFields(t, setup.body)
	form.Set("code", totpCode(t, keyOf(t, setup.body), 0))
	done := f.afterCodes(t, s, f.submit(t, s, form))
	// Nobody signs in: the person typed no password.
	if done.StatusCode != http.StatusOK || !strings.Contains(done.body, "Your second factor is on") || ssoCookie(done) != nil || len(f.completed()) != 0 {
		t.Fatalf("%d\n%s", done.StatusCode, done.body)
	}
	if ok, _ := f.factors.Confirmed(context.Background(), "acme", f.ada.ID); !ok {
		t.Error("no factor")
	}
	if f.count(t, `SELECT count(*) FROM sso_sessions`) != 0 {
		t.Error("a session")
	}
}

func TestAccountPageAsksForACodeBeforeTheFirstFactorUnderRequired(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	cookie := f.browser(t)
	shown := f.accountPage(t, cookie)
	if shown.StatusCode != http.StatusOK || strings.Contains(shown.body, `value="setup"`) || !strings.Contains(shown.body, `name="enrolment_code"`) {
		t.Fatalf("%d\n%s", shown.StatusCode, shown.body)
	}
	form := accountForm(t, shown.body)
	form.Set("action", "setup")
	form.Set("password", password)
	if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusUnauthorized || strings.Contains(res.body, "<img") {
		t.Fatalf("set-up without a code: %d", res.StatusCode)
	}
	form.Set("action", "confirm")
	form.Set("code", "123456")
	if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("confirm without a code: %d", res.StatusCode)
	}
	if f.count(t, `SELECT count(*) FROM totp_factors`) != 0 {
		t.Fatal("a factor")
	}
	// A wrong code, then the right one.
	form = accountForm(t, shown.body)
	form.Set("action", "prove")
	form.Set("enrolment_code", "00000000")
	if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d", res.StatusCode)
	}
	form.Set("enrolment_code", f.adminCode(t))
	ok := f.accountPost(t, cookie, form)
	if ok.StatusCode != http.StatusOK || !strings.Contains(ok.body, `value="setup"`) {
		t.Fatalf("%d\n%s", ok.StatusCode, ok.body)
	}
	// Another browser session of the same user has no proof.
	other := f.browser(t)
	if page := f.accountPage(t, other); strings.Contains(page.body, `value="setup"`) {
		t.Error("the proof of one session is in another")
	}
	form = accountForm(t, ok.body)
	form.Set("action", "setup")
	form.Set("password", password)
	setup := f.accountPost(t, cookie, form)
	if setup.StatusCode != http.StatusOK || !strings.Contains(setup.body, "<img") {
		t.Fatalf("%d\n%s", setup.StatusCode, setup.body)
	}
	confirm := accountForm(t, setup.body)
	confirm.Set("action", "confirm")
	confirm.Set("code", totpCode(t, keyOf(t, setup.body), 0))
	if done := f.accountPost(t, cookie, confirm); done.StatusCode != http.StatusOK || !strings.Contains(done.body, "The second factor is on.") {
		t.Fatalf("%d\n%s", done.StatusCode, done.body)
	}
	if f.count(t, `SELECT count(*) FROM mfa_enrolment_codes`) != 0 {
		t.Error("the code survived")
	}
}

func TestAccountPageSendsTheCodeByEmail(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	cookie := f.browser(t)
	form := accountForm(t, f.accountPage(t, cookie).body)
	form.Set("action", "send")
	if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusConflict {
		t.Fatalf("no mail server: %d", res.StatusCode)
	}
	f.kit.Configure(t)
	if err := directory.MarkEmailVerified(context.Background(), f.pool, "acme", f.ada.ID); err != nil {
		t.Fatal(err)
	}
	if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusOK || !strings.Contains(res.body, "A code was sent") {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	form.Set("action", "prove")
	form.Set("enrolment_code", f.kit.Deliver(t))
	if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusOK || !strings.Contains(res.body, `value="setup"`) {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	// Under optional nothing changes: no code is asked for.
	f.policy(t, "optional")
	if page := f.accountPage(t, f.browser(t)); !strings.Contains(page.body, `value="setup"`) || strings.Contains(page.body, `name="enrolment_code"`) {
		t.Errorf("under optional:\n%s", page.body)
	}
}

func TestWrongEnrolmentCodesAreLimitedInTheBrowser(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	s := f.password(t)
	last := 0
	for range 25 {
		res := f.prove(t, s, "00000000")
		if last = res.StatusCode; last == http.StatusTooManyRequests {
			if res.Header.Get("Retry-After") == "" {
				t.Error("no Retry-After")
			}
			break
		}
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("last: %d", last)
	}
}

func TestAccountPageLimitsCodesAndEmails(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	f.kit.Configure(t)
	if err := directory.MarkEmailVerified(context.Background(), f.pool, "acme", f.ada.ID); err != nil {
		t.Fatal(err)
	}
	cookie := f.browser(t)
	form := accountForm(t, f.accountPage(t, cookie).body)
	form.Set("action", "send")
	for range 3 {
		if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusOK {
			t.Fatalf("send: %d", res.StatusCode)
		}
	}
	if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("fourth send: %d", res.StatusCode)
	}
	form.Set("action", "prove")
	form.Set("enrolment_code", "00000000")
	last := 0
	for range 25 {
		if last = f.accountPost(t, cookie, form).StatusCode; last == http.StatusTooManyRequests {
			break
		}
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("last: %d", last)
	}
}

type recorder struct{ *httptest.ResponseRecorder }

func httpRecorder() recorder { return recorder{httptest.NewRecorder()} }

func (recorder) request() *http.Request {
	r := httptest.NewRequest(http.MethodGet, publicURL+"/t/acme/login", nil)
	return r
}

func (r recorder) result() *http.Response { return r.Result() }
