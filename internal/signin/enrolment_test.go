package signin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
)

// enrolling starts a sign-in of ada under the required policy and returns a
// function that posts to the paths below /sign-in/mfa with its challenge.
func (f fixture) enrolling(t *testing.T) (challenge string, post func(path string, extra map[string]any) response) {
	t.Helper()
	f.policy(t, "acme", "required")
	res := f.backend(t, login("ada", "correct horse battery"))
	challenge, _ = res.body["challenge"].(string)
	if res.status != 200 || res.body["status"] != "mfa_enrollment_required" || res.body["proof"] != "enrolment_code" || challenge == "" {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	noTokens(t, "enrollment", res)
	return challenge, func(path string, extra map[string]any) response {
		body := map[string]any{"challenge": challenge}
		for k, v := range extra {
			body[k] = v
		}
		return f.post(t, "/t/acme/sign-in/mfa"+path, "backend", body)
	}
}

// nothingConfirmed checks that no factor counts and no session exists.
func (f fixture) nothingConfirmed(t *testing.T) {
	t.Helper()
	if n := f.count(t, "SELECT count(*) FROM totp_factors WHERE confirmed_at IS NOT NULL"); n != 0 {
		t.Errorf("%d factors exist", n)
	}
	if n := f.sessions(t, false); n != 0 {
		t.Errorf("%d sessions exist", n)
	}
}

// nothingSetUp checks that not even an enrolment was started.
func (f fixture) nothingSetUp(t *testing.T) {
	t.Helper()
	if n := f.count(t, "SELECT count(*) FROM totp_factors"); n != 0 {
		t.Errorf("%d factors or enrolments exist", n)
	}
	if n := f.sessions(t, false); n != 0 {
		t.Errorf("%d sessions exist", n)
	}
}

func (f fixture) count(t *testing.T, query string) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A caller that has the password and nothing else cannot set up the first
// factor, and so cannot get tokens that say mfa.
func TestPasswordAloneCannotSetUpTheFirstFactor(t *testing.T) {
	f := newFixture(t)
	_, post := f.enrolling(t)

	for name, res := range map[string]response{
		"enroll":                 post("/enroll", nil),
		"enroll, empty code":     post("/enroll", map[string]any{"enrolment_code": ""}),
		"enroll, wrong code":     post("/enroll", map[string]any{"enrolment_code": "12345678"}),
		"enroll, not a code":     post("/enroll", map[string]any{"enrolment_code": "abc"}),
		"confirm":                post("/confirm", map[string]any{"code": "123456"}),
		"confirm, wrong code":    post("/confirm", map[string]any{"code": "123456", "enrolment_code": "12345678"}),
		"sign-in code step":      post("", map[string]any{"code": "123456"}),
		"send by email, no SMTP": post("/enrol-code", nil),
	} {
		noTokens(t, name, res)
		if res.status < 400 {
			t.Errorf("%s: %d %s", name, res.status, res.raw)
		}
	}
	if res := post("/enroll", nil); res.status != 401 || res.body["error"] != "enrolment_code_required" {
		t.Errorf("enroll: %d %s", res.status, res.raw)
	}
	if res := post("/enroll", map[string]any{"enrolment_code": "12345678"}); res.status != 401 || res.body["error"] != "invalid_enrolment_code" {
		t.Errorf("enroll with a wrong code: %d %s", res.status, res.raw)
	}
	f.nothingSetUp(t)
	if ok, err := f.factors.Confirmed(context.Background(), "acme", f.ada.ID); err != nil || ok {
		t.Errorf("confirmed %v %v", ok, err)
	}
	// The tries are in the audit log, with the user, and say why.
	reasons := map[string]int{}
	for _, e := range f.events(t, "acme") {
		if e.Action == "user.mfa_enroll" || e.Action == "user.mfa_enrol_proof" {
			if e.Outcome != "failure" || e.Actor.ID != directory.UUIDString(f.ada.ID) {
				t.Errorf("event %+v", e)
			}
			reasons[e.Action+"/"+e.Details["reason"].(string)]++
		}
	}
	if reasons["user.mfa_enroll/enrolment_code_required"] < 3 || reasons["user.mfa_enrol_proof/invalid_code"] < 2 {
		t.Errorf("reasons %v", reasons)
	}
	// And no factor exists for a later sign-in to find: the user still signs in
	// to the same step.
	if res := f.backend(t, login("ada", "correct horse battery")); res.body["status"] != "mfa_enrollment_required" {
		t.Errorf("next sign-in: %s", res.raw)
	}
}

func TestEnrolmentWithACodeOfAnAdministrator(t *testing.T) {
	f := newFixture(t)
	challenge, post := f.enrolling(t)
	code := f.adminCode(t)

	enrol := post("/enroll", map[string]any{"enrolment_code": code[:4] + " " + code[4:]})
	secret, _ := enrol.body["secret"].(string)
	if enrol.status != 200 || secret == "" {
		t.Fatalf("enroll: %d %s", enrol.status, enrol.raw)
	}
	// The code is not used up by the set-up of the app, which can be started
	// again; the factor is not set up until the app's code is right.
	if f.count(t, "SELECT count(*) FROM mfa_enrolment_codes") != 1 {
		t.Error("the code was used before the factor was confirmed")
	}
	done := post("/confirm", map[string]any{"code": f.code(t, secret)})
	if done.status != 200 || done.body["status"] != "authenticated" || !slices.Equal(amrOf(t, done), []any{"pwd", "otp", "mfa"}) {
		t.Fatalf("confirm: %d %s", done.status, done.raw)
	}
	if n := f.count(t, "SELECT count(*) FROM mfa_enrolment_codes"); n != 0 {
		t.Errorf("%d codes left", n)
	}
	// The same code, the same challenge, and a new sign-in: nothing works twice.
	if res := post("/enroll", nil); res.status != 400 || res.body["error"] != "invalid_challenge" {
		t.Errorf("used challenge: %d %s", res.status, res.raw)
	}
	_ = challenge

	var kinds []string
	for _, e := range f.events(t, "acme") {
		kinds = append(kinds, e.Action+"/"+e.Outcome)
	}
	for _, want := range []string{"user.mfa_enrol_proof/success", "user.mfa_enroll/success", "user.sign_in/success"} {
		if !slices.Contains(kinds, want) {
			t.Errorf("no event %s in %v", want, kinds)
		}
	}
	for _, e := range f.events(t, "acme") {
		if e.Action == "user.mfa_enrol_proof" && (e.Details["via"] != "admin" || e.Details["client"] != "backend") {
			t.Errorf("proof %+v", e)
		}
	}
	// The notice that a factor was added still goes out, and no code is in it.
	notices := f.inbox.Messages(t)
	found := false
	for _, n := range notices {
		found = found || strings.Contains(n.Data, "second factor was added")
		if strings.Contains(n.Data, code) || strings.Contains(n.Data, code[:4]+" "+code[4:]) {
			t.Errorf("the code is in a notice: %s", n.Data)
		}
	}
	if !found {
		t.Errorf("no notice that a factor was added: %d messages", len(notices))
	}
	raw, _ := json.Marshal(f.events(t, "acme"))
	if strings.Contains(string(raw)+f.logs.String(), code) || strings.Contains(string(raw)+f.logs.String(), secret) {
		t.Error("a code or a secret is in the audit trail or the log")
	}
}

func TestEnrolmentCodeIsUsedOnceAndForOneSignIn(t *testing.T) {
	f := newFixture(t)
	_, post := f.enrolling(t)
	code := f.adminCode(t)
	if res := post("/enroll", map[string]any{"enrolment_code": code}); res.status != 200 {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	// A second sign-in (the attacker's, or the same user's) replaces the
	// challenge, and the code that the first one proved is of no use to it.
	_, second := f.enrolling(t)
	if res := second("/enroll", map[string]any{"enrolment_code": code}); res.status != 401 || res.body["error"] != "invalid_enrolment_code" {
		t.Errorf("replay on another sign-in: %d %s", res.status, res.raw)
	}
	if res := second("/enroll", nil); res.status != 401 || res.body["error"] != "enrolment_code_required" {
		t.Errorf("other sign-in without the code: %d %s", res.status, res.raw)
	}
	f.nothingConfirmed(t)
}

func TestFiveWrongEnrolmentCodesDiscardTheCode(t *testing.T) {
	f := newFixture(t)
	_, post := f.enrolling(t)
	code := f.adminCode(t)
	wrong := "00000000"
	if code == wrong {
		wrong = "11111111"
	}
	for i := range 5 {
		if res := post("/enroll", map[string]any{"enrolment_code": wrong}); res.status != 401 || res.body["error"] != "invalid_enrolment_code" {
			t.Fatalf("try %d: %d %s", i, res.status, res.raw)
		}
	}
	if res := post("/enroll", map[string]any{"enrolment_code": code}); res.status != 401 || res.body["error"] != "invalid_enrolment_code" {
		t.Errorf("the right code after five wrong ones: %d %s", res.status, res.raw)
	}
	f.nothingSetUp(t)
}

func TestExpiredEnrolmentCode(t *testing.T) {
	f := newFixture(t)
	_, post := f.enrolling(t)
	code := f.adminCode(t)
	f.exec(t, "UPDATE mfa_enrolment_codes SET expires_at = now() - interval '1 second'")
	if res := post("/enroll", map[string]any{"enrolment_code": code}); res.status != 401 || res.body["error"] != "invalid_enrolment_code" {
		t.Errorf("%d %s", res.status, res.raw)
	}
	// A proof that ran out does not set up the factor either.
	code = f.adminCode(t)
	res := post("/enroll", map[string]any{"enrolment_code": code})
	secret, _ := res.body["secret"].(string)
	if secret == "" {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	f.exec(t, "UPDATE mfa_enrolment_codes SET expires_at = now() - interval '1 second'")
	if res := post("/confirm", map[string]any{"code": f.code(t, secret)}); res.status != 401 || res.body["error"] != "enrolment_code_required" {
		t.Errorf("confirm after the proof ran out: %d %s", res.status, res.raw)
	}
	f.nothingConfirmed(t)
}

func TestEnrolmentCodeOfAnotherUserOrTenant(t *testing.T) {
	f := newFixture(t)
	_, post := f.enrolling(t)
	grace, err := directory.UserByLogin(context.Background(), f.pool, "acme", "grace@acme.com")
	if err != nil {
		t.Fatal(err)
	}
	code, err := f.kit.Store.Issue(context.Background(), "acme", grace.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if res := post("/enroll", map[string]any{"enrolment_code": code}); res.status != 401 || res.body["error"] != "invalid_enrolment_code" {
		t.Errorf("code of another user: %d %s", res.status, res.raw)
	}
	// The same person in another tenant.
	globex, err := directory.UserByLogin(context.Background(), f.pool, "globex", "ada@acme.com")
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.kit.Store.Issue(context.Background(), "globex", globex.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if res := post("/enroll", map[string]any{"enrolment_code": other}); res.status != 401 || res.body["error"] != "invalid_enrolment_code" {
		t.Errorf("code of another tenant: %d %s", res.status, res.raw)
	}
	f.nothingSetUp(t)
}

func TestEnrolmentCodeByEmail(t *testing.T) {
	f := newFixture(t)
	_, post := f.enrolling(t)
	// The address is not verified: an administrator has to issue the code.
	if res := post("/enrol-code", nil); res.status != 409 || res.body["error"] != "enrolment_code_unavailable" {
		t.Fatalf("unverified: %d %s", res.status, res.raw)
	}
	if err := directory.MarkEmailVerified(context.Background(), f.pool, "acme", f.ada.ID); err != nil {
		t.Fatal(err)
	}
	if res := post("/enrol-code", nil); res.status != http.StatusNoContent {
		t.Fatalf("send: %d %s", res.status, res.raw)
	}
	code := f.kit.Deliver(t)
	if code == "" {
		t.Fatal("no code in the mail")
	}
	// A code in the mail works for the sign-in that asked for it.
	enrol := post("/enroll", map[string]any{"enrolment_code": code})
	secret, _ := enrol.body["secret"].(string)
	if enrol.status != 200 || secret == "" {
		t.Fatalf("enroll: %d %s", enrol.status, enrol.raw)
	}
	done := post("/confirm", map[string]any{"code": f.code(t, secret)})
	if done.status != 200 || !slices.Equal(amrOf(t, done), []any{"pwd", "otp", "mfa"}) {
		t.Fatalf("confirm: %d %s", done.status, done.raw)
	}
	var sent, proof bool
	for _, e := range f.events(t, "acme") {
		sent = sent || (e.Action == "user.mfa_enrol_code_send" && e.Outcome == "success")
		proof = proof || (e.Action == "user.mfa_enrol_proof" && e.Outcome == "success" && e.Details["via"] == "email")
	}
	if !sent || !proof {
		t.Errorf("sent %v, proof %v", sent, proof)
	}
}

func TestEnrolmentCodeByEmailNeedsAMailServer(t *testing.T) {
	f := newFixture(t)
	if err := directory.MarkEmailVerified(context.Background(), f.pool, "acme", f.ada.ID); err != nil {
		t.Fatal(err)
	}
	f.exec(t, "DELETE FROM smtp_settings")
	_, post := f.enrolling(t)
	if res := post("/enrol-code", nil); res.status != 409 || res.body["error"] != "enrolment_code_unavailable" {
		t.Errorf("%d %s", res.status, res.raw)
	}
	if n := f.count(t, "SELECT count(*) FROM mfa_enrolment_codes"); n != 0 {
		t.Errorf("%d codes", n)
	}
	// An administrator's code works all the same.
	if res := post("/enroll", map[string]any{"enrolment_code": f.adminCode(t)}); res.status != 200 {
		t.Errorf("%d %s", res.status, res.raw)
	}
}

func TestEnrolmentCodeEmailsAreLimited(t *testing.T) {
	f := newFixture(t)
	if err := directory.MarkEmailVerified(context.Background(), f.pool, "acme", f.ada.ID); err != nil {
		t.Fatal(err)
	}
	_, post := f.enrolling(t)
	for i := range 3 {
		if res := post("/enrol-code", nil); res.status != http.StatusNoContent {
			t.Fatalf("send %d: %d %s", i, res.status, res.raw)
		}
	}
	res := post("/enrol-code", nil)
	if res.status != 429 || res.body["error"] != "too_many_attempts" || res.header.Get("Retry-After") == "" {
		t.Errorf("fourth: %d %s", res.status, res.raw)
	}
}

func TestEnrolmentCodeNeedsAnEnrolmentChallenge(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "acme", "optional")
	// A user who has a factor gets the code step, not the enrolment step, and
	// its challenge is not for the enrolment endpoints.
	secret, _ := f.withFactor(t)
	_ = secret
	res := f.backend(t, login("ada", "correct horse battery"))
	if res.body["status"] != "mfa_required" {
		t.Fatalf("%s", res.raw)
	}
	for _, path := range []string{"/enrol-code", "/enroll", "/confirm"} {
		if got := f.post(t, "/t/acme/sign-in/mfa"+path, "backend", map[string]any{"challenge": res.body["challenge"], "enrolment_code": f.adminCode(t), "code": "123456"}); got.status != 400 || got.body["error"] != "invalid_challenge" {
			t.Errorf("%s: %d %s", path, got.status, got.raw)
		}
	}
}

// Under optional nothing changes, and a user with a factor cannot replace it
// without the code of the factor.
func TestOptionalPolicyAndReplacingAFactor(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "acme", "optional")
	access, _ := f.signedIn(t)
	sid := sessionID(t, access)
	// No code is asked for under optional.
	res := f.post(t, "/t/acme/mfa/enroll", "backend", ada(map[string]any{"session_id": sid}))
	secret, _ := res.body["secret"].(string)
	if res.status != 200 || secret == "" {
		t.Fatalf("optional enroll: %d %s", res.status, res.raw)
	}
	if res := f.post(t, "/t/acme/mfa/enrol-code", "backend", ada(map[string]any{"session_id": sid})); res.status != 409 || res.body["error"] != "enrolment_code_not_needed" {
		t.Errorf("code under optional: %d %s", res.status, res.raw)
	}
	if res := f.post(t, "/t/acme/mfa/confirm", "backend", ada(map[string]any{"session_id": sid, "code": f.code(t, secret)})); res.status != http.StatusNoContent {
		t.Fatalf("optional confirm: %d %s", res.status, res.raw)
	}
	// The factor is there: a new one cannot be started over it, with a code or
	// without, and removing it takes a code of it.
	f.policy(t, "acme", "required")
	for _, extra := range []map[string]any{nil, {"enrolment_code": f.adminCode(t)}} {
		body := map[string]any{"session_id": sid}
		for k, v := range extra {
			body[k] = v
		}
		if res := f.post(t, "/t/acme/mfa/enroll", "backend", ada(body)); res.status != 409 || res.body["error"] != "mfa_already_enrolled" {
			t.Errorf("replace %v: %d %s", extra, res.status, res.raw)
		}
	}
	f.policy(t, "acme", "optional")
	if res := f.post(t, "/t/acme/mfa/remove", "backend", ada(map[string]any{"session_id": sid})); res.status != 400 {
		t.Errorf("remove without a code: %d %s", res.status, res.raw)
	}
	if res := f.post(t, "/t/acme/mfa/remove", "backend", ada(map[string]any{"session_id": sid, "code": wrongCode(t, secret)})); res.status != 401 {
		t.Errorf("remove with a wrong code: %d %s", res.status, res.raw)
	}
	if ok, _ := f.factors.Confirmed(context.Background(), "acme", f.ada.ID); !ok {
		t.Error("the factor went")
	}
}

// A user who is signed in already, with a password-only session from before the
// policy was required, needs the code too.
func TestRequiredPolicyAsksSignedInUsersForTheCodeToo(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "acme", "optional")
	access, _ := f.signedIn(t)
	sid := sessionID(t, access)
	f.policy(t, "acme", "required")
	enrol := func(extra map[string]any) response {
		extra["session_id"] = sid
		return f.post(t, "/t/acme/mfa/enroll", "backend", ada(extra))
	}
	if res := enrol(map[string]any{}); res.status != 401 || res.body["error"] != "enrolment_code_required" {
		t.Errorf("without a code: %d %s", res.status, res.raw)
	}
	if res := enrol(map[string]any{"enrolment_code": "12345678"}); res.status != 401 || res.body["error"] != "invalid_enrolment_code" {
		t.Errorf("wrong code: %d %s", res.status, res.raw)
	}
	confirm := func(extra map[string]any) response {
		extra["session_id"] = sid
		return f.post(t, "/t/acme/mfa/confirm", "backend", ada(extra))
	}
	if res := confirm(map[string]any{"code": "123456"}); res.status != 401 || res.body["error"] != "enrolment_code_required" {
		t.Errorf("confirm without a code: %d %s", res.status, res.raw)
	}
	if n := f.count(t, "SELECT count(*) FROM totp_factors"); n != 0 {
		t.Errorf("%d factors or enrolments exist", n)
	}
}

// A signed-in user asks for the code by email through the direct endpoint, and
// a user who needs no code is told so.
func TestSignedInUserAsksForTheEnrolmentCode(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "acme", "optional")
	access, _ := f.signedIn(t)
	sid := sessionID(t, access)
	send := func() response {
		return f.post(t, "/t/acme/mfa/enrol-code", "backend", ada(map[string]any{"session_id": sid}))
	}
	if res := send(); res.status != http.StatusConflict || res.body["error"] != "enrolment_code_not_needed" {
		t.Errorf("optional policy: %d %s", res.status, res.raw)
	}
	f.policy(t, "acme", "required")
	if res := send(); res.status != http.StatusConflict || res.body["error"] != "enrolment_code_unavailable" {
		t.Errorf("unverified email: %d %s", res.status, res.raw)
	}
	if err := directory.MarkEmailVerified(context.Background(), f.pool, "acme", f.ada.ID); err != nil {
		t.Fatal(err)
	}
	if res := send(); res.status != http.StatusNoContent {
		t.Errorf("verified email: %d %s", res.status, res.raw)
	}
}

// Wrong codes are counted per user, so guessing across challenges stops too.
func TestWrongEnrolmentCodesAreLimitedPerUser(t *testing.T) {
	f := newFixture(t)
	_, post := f.enrolling(t)
	last := response{}
	for range 25 {
		last = post("/enroll", map[string]any{"enrolment_code": "00000000"})
		if last.status == http.StatusTooManyRequests {
			break
		}
	}
	if last.status != http.StatusTooManyRequests || last.body["error"] != "too_many_attempts" || last.header.Get("Retry-After") == "" {
		t.Errorf("last: %d %s", last.status, last.raw)
	}
	f.nothingSetUp(t)
}
