package login_test

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
)

var regexpCodes = regexp.MustCompile(`<li>([a-z2-9]{5}-[a-z2-9]{5})</li>`)

func (f *fixture) recoveryCodes(t *testing.T) []string {
	t.Helper()
	codes, err := f.factors.NewRecoveryCodes(context.Background(), "acme", f.ada.ID)
	if err != nil {
		t.Fatal(err)
	}
	return codes
}

func TestStepOffersAndTakesARecoveryCode(t *testing.T) {
	f := newFixture(t)
	f.withFactor(t)
	codes := f.recoveryCodes(t)
	s := f.password(t)

	shown := f.showStep(t, s)
	if !strings.Contains(shown.body, "Use a recovery code") || strings.Contains(shown.body, `name="recovery"`) {
		t.Fatalf("the page does not offer recovery codes:\n%s", shown.body)
	}
	// The variant asks for a recovery code, and its form keeps the variant.
	req, _ := http.NewRequest(http.MethodGet, f.url+s.path+"?step="+url.QueryEscape(s.id)+"&recovery=1", nil)
	for _, c := range s.cookies {
		req.AddCookie(c)
	}
	variant := send(t, req)
	if !strings.Contains(variant.body, "Use a recovery code</h1>") || !strings.Contains(variant.body, `action="mfa?recovery=1"`) ||
		strings.Contains(variant.body, `inputmode="numeric"`) || !strings.Contains(variant.body, "Use the code of the app") {
		t.Fatalf("the variant:\n%s", variant.body)
	}
	recovery := s
	recovery.path += "?recovery=1"
	form := pageFields(t, variant.body)
	form.Set("code", "aaaaa-aaaaa")
	wrong := f.submit(t, recovery, form)
	if wrong.StatusCode != http.StatusUnauthorized || !strings.Contains(wrong.body, `action="mfa?recovery=1"`) || len(f.completed()) != 0 {
		t.Fatalf("wrong: %d\n%s", wrong.StatusCode, wrong.body)
	}
	form = pageFields(t, wrong.body)
	form.Set("code", strings.ToUpper(codes[0]))
	done := f.submit(t, recovery, form)
	if done.StatusCode != http.StatusSeeOther || ssoCookie(done) == nil {
		t.Fatalf("right code: %d\n%s", done.StatusCode, done.body)
	}
	if completed := f.completed(); len(completed) != 1 || strings.Join(completed[0].Session.AMR, ",") != "pwd,otp,mfa" {
		t.Fatalf("completed %+v", completed)
	}
	// Once only.
	again := f.password(t)
	form = pageFields(t, f.showStep(t, again).body)
	form.Set("code", codes[0])
	if res := f.submit(t, again, form); res.StatusCode != http.StatusUnauthorized || len(f.completed()) != 1 {
		t.Errorf("reused: %d", res.StatusCode)
	}
	if got := f.auditOf(t, "user.mfa_recovery_use", audit.Success); len(got) != 1 || got[0].Details["codes_left"] != float64(9) {
		t.Errorf("audit %+v", got)
	}
	if got := f.auditOf(t, "user.mfa_verify", audit.Failure); len(got) != 2 || got[0].Details["via"] != "browser" {
		t.Errorf("failures %+v", got)
	}
	for _, c := range codes {
		if strings.Contains(f.logs.String(), strings.ReplaceAll(c, "-", "")) {
			t.Errorf("the code %s is in the log", c)
		}
	}
}

// The first factor shows its recovery codes once, before the sign-in goes on.
func TestFirstFactorShowsItsRecoveryCodesOnce(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	s := f.password(t)
	f.prove(t, s, f.adminCode(t))
	form := pageFields(t, f.showStep(t, s).body)
	form.Set("action", "setup")
	setup := f.submit(t, s, form)
	secret := keyOf(t, setup.body)
	confirm := pageFields(t, setup.body)
	confirm.Set("code", totpCode(t, secret, 0))
	shown := f.submit(t, s, confirm)
	if shown.StatusCode != http.StatusOK || !strings.Contains(shown.body, "Save your recovery codes") || shown.Header.Get("Cache-Control") != "no-store" ||
		ssoCookie(shown) != nil || len(f.completed()) != 0 {
		t.Fatalf("%d\n%s", shown.StatusCode, shown.body)
	}
	var codes []string
	for _, m := range regexpCodes.FindAllStringSubmatch(shown.body, -1) {
		codes = append(codes, m[1])
	}
	if len(codes) != 10 {
		t.Fatalf("%d codes on the page:\n%s", len(codes), shown.body)
	}
	if left, err := f.factors.RecoveryCodesLeft(context.Background(), "acme", f.ada.ID); err != nil || left != 10 {
		t.Fatalf("%d %v", left, err)
	}
	// The step of the confirmation is gone: it cannot be sent again.
	if res := f.submit(t, s, confirm); res.StatusCode == http.StatusSeeOther || len(f.completed()) != 0 {
		t.Errorf("the old step still works: %d", res.StatusCode)
	}
	// Reloading shows no codes, and goes on all the same.
	next := pageFields(t, shown.body)
	reloaded := f.showStep(t, step{path: s.path, id: next.Get("step"), cookies: s.cookies})
	if !strings.Contains(reloaded.body, "cannot be shown again") || strings.Contains(reloaded.body, codes[0]) {
		t.Errorf("reload:\n%s", reloaded.body)
	}
	// Another browser cannot go on with it.
	if res := f.submit(t, step{path: s.path, id: next.Get("step")}, next); res.StatusCode == http.StatusSeeOther {
		t.Errorf("without the cookie: %d", res.StatusCode)
	}
	done := f.submit(t, s, next)
	if done.StatusCode != http.StatusSeeOther || ssoCookie(done) == nil || len(f.completed()) != 1 {
		t.Fatalf("continue: %d\n%s", done.StatusCode, done.body)
	}
	if res := f.submit(t, s, next); res.StatusCode == http.StatusSeeOther || len(f.completed()) != 1 {
		t.Errorf("continued twice: %d", res.StatusCode)
	}
	// The codes work and are not in the log.
	again := f.password(t)
	form = pageFields(t, f.showStep(t, again).body)
	form.Set("code", codes[3])
	if res := f.submit(t, again, form); res.StatusCode != http.StatusSeeOther {
		t.Errorf("a shown code: %d", res.StatusCode)
	}
	for _, c := range codes {
		if strings.Contains(f.logs.String(), strings.ReplaceAll(c, "-", "")) {
			t.Errorf("the code %s is in the log", c)
		}
	}
}

// A step that has not confirmed a factor cannot be turned into the step that
// shows the codes by asking.
func TestAStepWithoutAConfirmationDoesNotContinue(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "required")
	s := f.password(t)
	f.prove(t, s, f.adminCode(t))
	form := pageFields(t, f.showStep(t, s).body)
	form.Set("action", "continue")
	if res := f.submit(t, s, form); res.StatusCode == http.StatusSeeOther || len(f.completed()) != 0 || ssoCookie(res) != nil {
		t.Errorf("%d", res.StatusCode)
	}
}

// The account page shows the recovery codes of a new factor, once, counts them,
// warns when few are left, and makes new ones with the password and a code.
func TestAccountPageRecoveryCodes(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "optional")
	cookie := f.browser(t)
	form := accountForm(t, f.accountPage(t, cookie).body)
	form.Set("action", "setup")
	form.Set("password", password)
	setup := f.accountPost(t, cookie, form)
	form = accountForm(t, setup.body)
	form.Set("action", "confirm")
	secret := keyOf(t, setup.body)
	form.Set("code", totpCode(t, secret, 0))
	done := f.accountPost(t, cookie, form)
	var codes []string
	for _, m := range regexpCodes.FindAllStringSubmatch(done.body, -1) {
		codes = append(codes, m[1])
	}
	if done.StatusCode != http.StatusOK || len(codes) != 10 || !strings.Contains(done.body, "The second factor is on.") || done.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d\n%s", done.StatusCode, done.body)
	}
	// Shown once: the page that follows has the count, not the codes.
	again := f.accountPage(t, cookie)
	if !strings.Contains(again.body, "You have 10 recovery codes left") || strings.Contains(again.body, codes[0]) || strings.Contains(again.body, `class="alert"`) {
		t.Fatalf("count:\n%s", again.body)
	}
	// Uses bring the count down, and at two or fewer the page warns.
	for i := range 8 {
		if err := f.factors.Verify(context.Background(), "acme", f.ada.ID, codes[i]); err != nil {
			t.Fatal(err)
		}
	}
	warned := f.accountPage(t, cookie)
	if !strings.Contains(warned.body, "You have only 2 recovery codes left") {
		t.Fatalf("warning:\n%s", warned.body)
	}
	regenerate := func(password, code string) response {
		fields := accountForm(t, warned.body)
		fields.Set("action", "regenerate")
		fields.Set("password", password)
		fields.Set("code", code)
		return f.accountPost(t, cookie, fields)
	}
	// Both the password and a code are needed.
	if res := regenerate("a wrong password", codes[8]); res.StatusCode != http.StatusUnauthorized || len(regexpCodes.FindAllString(res.body, -1)) != 0 {
		t.Errorf("wrong password: %d", res.StatusCode)
	}
	if res := regenerate(password, "aaaaa-aaaaa"); res.StatusCode != http.StatusUnauthorized || len(regexpCodes.FindAllString(res.body, -1)) != 0 {
		t.Errorf("wrong code: %d", res.StatusCode)
	}
	if left, _ := f.factors.RecoveryCodesLeft(context.Background(), "acme", f.ada.ID); left != 2 {
		t.Fatalf("a refused request changed the codes: %d", left)
	}
	// With a recovery code as the factor, which is used up with it.
	res := regenerate(password, codes[8])
	var fresh []string
	for _, m := range regexpCodes.FindAllStringSubmatch(res.body, -1) {
		fresh = append(fresh, m[1])
	}
	if res.StatusCode != http.StatusOK || len(fresh) != 10 || !strings.Contains(res.body, "no longer work") {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	if err := f.factors.Verify(context.Background(), "acme", f.ada.ID, codes[9]); err == nil {
		t.Error("an old code still works")
	}
	if err := f.factors.Verify(context.Background(), "acme", f.ada.ID, fresh[0]); err != nil {
		t.Errorf("a new code: %v", err)
	}
	if got := f.auditOf(t, "user.mfa_recovery_regenerate", audit.Success); len(got) != 1 || got[0].Details["via"] != "account" {
		t.Errorf("audit %+v", got)
	}
	if got := f.auditOf(t, "user.mfa_recovery_regenerate", audit.Failure); len(got) != 2 {
		t.Errorf("failures %+v", got)
	}
	for _, c := range append(codes, fresh...) {
		if strings.Contains(f.logs.String(), strings.ReplaceAll(c, "-", "")) {
			t.Errorf("the code %s is in the log", c)
		}
	}
}

func TestAccountPageWithoutRecoveryCodesWarnsAndHasNoFormWithoutAFactor(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "optional")
	cookie := f.browser(t)
	if res := f.accountPage(t, cookie); strings.Contains(res.body, "Recovery codes") {
		t.Errorf("recovery codes without a factor:\n%s", res.body)
	}
	form := accountForm(t, f.accountPage(t, cookie).body)
	form.Set("action", "regenerate")
	form.Set("password", password)
	form.Set("code", "aaaaa-aaaaa")
	if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusConflict {
		t.Errorf("regenerate without a factor: %d", res.StatusCode)
	}
	f.withFactor(t) // a factor made without codes, as the direct API does by default
	res := f.accountPage(t, cookie)
	if !strings.Contains(res.body, "You have no recovery codes.") || !strings.Contains(res.body, `class="alert"`) {
		t.Errorf("no warning:\n%s", res.body)
	}
}

// Wrong codes lock the regeneration like they lock everything else.
func TestAccountPageRegenerationIsLimited(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "optional")
	cookie := f.browser(t)
	f.withFactor(t)
	f.recoveryCodes(t)
	form := accountForm(t, f.accountPage(t, cookie).body)
	form.Set("action", "regenerate")
	form.Set("password", password)
	form.Set("code", "aaaaa-aaaaa")
	for range 5 {
		if res := f.accountPost(t, cookie, form); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong code: %d", res.StatusCode)
		}
	}
	res := f.accountPost(t, cookie, form)
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" || len(regexpCodes.FindAllString(res.body, -1)) != 0 {
		t.Errorf("after wrong codes: %d", res.StatusCode)
	}
	if got := f.auditOf(t, "user.mfa_recovery_regenerate", audit.Failure); len(got) != 6 || got[5].Details["reason"] != "rate_limited" {
		t.Errorf("failures %+v", got)
	}
}
