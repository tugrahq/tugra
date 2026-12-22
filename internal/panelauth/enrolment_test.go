package panelauth_test

import (
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
)

const panelPath = "/api/v1/panel/sign-in/mfa"

func (f fixture) enrolling(t *testing.T, realm, login string) (challenge string, post func(path string, extra map[string]any) reply) {
	t.Helper()
	f.policy(t, orSystem(realm), "required")
	res := f.signIn(t, realm, login, password)
	challenge, _ = res.body["challenge"].(string)
	if res.status != 200 || res.body["status"] != "mfa_enrollment_required" || res.body["proof"] != "enrolment_code" || hasCookie(f, res) {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	return challenge, func(path string, extra map[string]any) reply {
		body := map[string]any{"realm": realm, "challenge": challenge}
		for k, v := range extra {
			body[k] = v
		}
		return f.do(t, call{method: "POST", path: panelPath + path, body: body})
	}
}

func orSystem(realm string) string {
	if realm == "" {
		return directory.SystemTenant
	}
	return realm
}

func TestPasswordAloneCannotSetUpTheFirstFactorOfAPanelUser(t *testing.T) {
	f := newFixture(t)
	_, post := f.enrolling(t, "acme", "ann@acme.example")
	for name, res := range map[string]reply{
		"enroll":             post("/enroll", nil),
		"enroll, wrong code": post("/enroll", map[string]any{"enrolment_code": "12345678"}),
		"confirm":            post("/confirm", map[string]any{"code": "123456"}),
		"send, no mail":      post("/enrol-code", nil),
	} {
		if res.status < 400 || hasCookie(f, res) || res.body["secret"] != nil {
			t.Errorf("%s: %d %s", name, res.status, res.raw)
		}
	}
	if res := post("/enroll", nil); res.status != 401 || res.body["error"] != "enrolment_code_required" {
		t.Errorf("%d %s", res.status, res.raw)
	}
	if res := post("/enroll", map[string]any{"enrolment_code": "12345678"}); res.status != 401 || res.body["error"] != "invalid_enrolment_code" {
		t.Errorf("%d %s", res.status, res.raw)
	}
	var n int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM totp_factors").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d factors, %v", n, err)
	}
	if f.count(t, "acme", "user.mfa_enroll", "failure") < 3 || f.count(t, "acme", "user.mfa_enrol_proof", "failure") < 1 {
		t.Errorf("the tries are not in the audit log: %+v", f.events(t, "acme"))
	}
}

func TestEnrolmentCodeOfAnAdministratorSetsUpTheFirstFactorOnce(t *testing.T) {
	f := newFixture(t)
	secret := f.enrol(t, "acme", "ann@acme.example")
	if secret == "" {
		t.Fatal("no secret")
	}
	if f.count(t, "acme", "user.mfa_enrol_proof", "success") != 1 {
		t.Errorf("events %+v", f.events(t, "acme"))
	}
	var n int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM mfa_enrolment_codes").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d codes left, %v", n, err)
	}
}

func TestEnrolmentCodeIsForOneSignInUserAndRealm(t *testing.T) {
	f := newFixture(t)
	code := f.adminCode(t, "acme", "ann@acme.example")
	_, post := f.enrolling(t, "acme", "ann@acme.example")
	// The code was issued before the sign-in and works for it: that is the
	// order in which a person gets it. Another sign-in cannot use the same one.
	if res := post("/enroll", map[string]any{"enrolment_code": code}); res.status != 200 {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	_, second := f.enrolling(t, "acme", "ann@acme.example")
	if res := second("/enroll", map[string]any{"enrolment_code": code}); res.status != 401 || res.body["error"] != "invalid_enrolment_code" {
		t.Errorf("another sign-in: %d %s", res.status, res.raw)
	}
	// Bob's code does not open Ann's.
	bob := f.adminCode(t, "acme", "bob@acme.example")
	_, third := f.enrolling(t, "acme", "ann@acme.example")
	if res := third("/enroll", map[string]any{"enrolment_code": bob}); res.status != 401 {
		t.Errorf("the code of another user: %d %s", res.status, res.raw)
	}
	// Five wrong tries end the code.
	_, fourth := f.enrolling(t, "globex", "gus@globex.example")
	gus := f.adminCode(t, "globex", "gus@globex.example")
	wrong := "00000000"
	if gus == wrong {
		wrong = "11111111"
	}
	for range 5 {
		fourth("/enroll", map[string]any{"enrolment_code": wrong})
	}
	if res := fourth("/enroll", map[string]any{"enrolment_code": gus}); res.status != 401 {
		t.Errorf("a discarded code: %d %s", res.status, res.raw)
	}
}

func TestEnrolmentCodeByEmailForAPanelUser(t *testing.T) {
	f := newFixture(t)
	_, post := f.enrolling(t, "acme", "ann@acme.example")
	// The address is not verified, and there is no mail server yet.
	if res := post("/enrol-code", nil); res.status != 409 || res.body["error"] != "enrolment_code_unavailable" {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	f.kit.Configure(t)
	if res := post("/enrol-code", nil); res.status != 409 {
		t.Fatalf("not verified: %d %s", res.status, res.raw)
	}
	if err := directory.MarkEmailVerified(ctx, f.pool, "acme", f.users["ann"].ID); err != nil {
		t.Fatal(err)
	}
	if res := post("/enrol-code", nil); res.status != 204 {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	code := f.kit.Deliver(t)
	if code == "" {
		t.Fatalf("code %q", code)
	}
	res := post("/enroll", map[string]any{"enrolment_code": code})
	secret, _ := res.body["secret"].(string)
	if res.status != 200 || secret == "" {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if done := post("/confirm", map[string]any{"code": f.code(t, secret)}); done.status != 200 || done.body["status"] != "authenticated" {
		t.Fatalf("%d %s", done.status, done.raw)
	}
	// The system realm has no email: its users get a code from the command line.
	_, system := f.enrolling(t, "", "root@system.example")
	if res := system("/enrol-code", nil); res.status != 409 || res.body["error"] != "enrolment_code_unavailable" {
		t.Errorf("system realm: %d %s", res.status, res.raw)
	}
}

func TestWrongPanelEnrolmentCodesAreLimitedPerUser(t *testing.T) {
	f := newFixture(t)
	_, post := f.enrolling(t, "acme", "ann@acme.example")
	last := reply{}
	for range 25 {
		last = post("/enroll", map[string]any{"enrolment_code": "00000000"})
		if last.status == 429 {
			break
		}
	}
	if last.status != 429 || last.body["error"] != "too_many_attempts" {
		t.Errorf("last: %d %s", last.status, last.raw)
	}
	if f.count(t, "acme", "user.mfa_enrol_proof", "failure") < 20 {
		t.Errorf("events %+v", f.events(t, "acme"))
	}
}

func TestPanelEnrolmentCodeEmailsAreLimited(t *testing.T) {
	f := newFixture(t)
	f.kit.Configure(t)
	if err := directory.MarkEmailVerified(ctx, f.pool, "acme", f.users["ann"].ID); err != nil {
		t.Fatal(err)
	}
	_, post := f.enrolling(t, "acme", "ann@acme.example")
	for i := range 3 {
		if res := post("/enrol-code", nil); res.status != 204 {
			t.Fatalf("send %d: %d %s", i, res.status, res.raw)
		}
	}
	if res := post("/enrol-code", nil); res.status != 429 || res.header.Get("Retry-After") == "" {
		t.Errorf("fourth: %d %s", res.status, res.raw)
	}
}
