package signin_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// withRecoveryCodes gives ada a factor and recovery codes, through the
// self-service endpoints, and returns the secret, the session and the codes.
func (f fixture) withRecoveryCodes(t *testing.T) (secret, sid string, codes []string) {
	t.Helper()
	f.policy(t, "acme", "optional")
	access, _ := f.signedIn(t)
	sid = sessionID(t, access)
	res := f.post(t, "/t/acme/mfa/enroll", "backend", ada(map[string]any{"session_id": sid}))
	secret, _ = res.body["secret"].(string)
	res = f.post(t, "/t/acme/mfa/confirm", "backend", ada(map[string]any{"session_id": sid, "code": f.code(t, secret), "recovery_codes": true}))
	list, _ := res.body["recovery_codes"].([]any)
	if res.status != 200 || len(list) != 10 {
		t.Fatalf("confirm: %d %s", res.status, res.raw)
	}
	for _, c := range list {
		codes = append(codes, c.(string))
	}
	return secret, sid, codes
}

// challenge starts a sign-in of ada that waits for the second factor.
func (f fixture) challenge(t *testing.T) string {
	t.Helper()
	res := f.backend(t, login("ada", "correct horse battery"))
	c, _ := res.body["challenge"].(string)
	if res.body["status"] != "mfa_required" || c == "" {
		t.Fatalf("%s", res.raw)
	}
	return c
}

func (f fixture) recoveryStep(t *testing.T, challenge, code string) response {
	t.Helper()
	return f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": challenge, "recovery_code": code})
}

func TestConfirmAsksForRecoveryCodes(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "acme", "optional")
	access, _ := f.signedIn(t)
	sid := sessionID(t, access)
	res := f.post(t, "/t/acme/mfa/enroll", "backend", ada(map[string]any{"session_id": sid}))
	secret, _ := res.body["secret"].(string)
	// Without the field the answer is the 204 of before, and no codes exist.
	if res := f.post(t, "/t/acme/mfa/confirm", "backend", ada(map[string]any{"session_id": sid, "code": f.code(t, secret)})); res.status != http.StatusNoContent {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if n := f.count(t, "SELECT count(*) FROM mfa_recovery_codes"); n != 0 {
		t.Fatalf("%d codes without asking", n)
	}
	// The codes are made on demand, with the password and a code.
	res = f.post(t, "/t/acme/mfa/recovery-codes", "backend", ada(map[string]any{"session_id": sid, "code": f.code(t, secret)}))
	if res.status != 200 || res.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s %v", res.status, res.raw, res.header)
	}
	if list, _ := res.body["recovery_codes"].([]any); len(list) != 10 {
		t.Fatalf("%s", res.raw)
	}
}

func TestSignInWithARecoveryCode(t *testing.T) {
	f := newFixture(t)
	secret, _, codes := f.withRecoveryCodes(t)
	before := f.sessions(t, false)
	challenge := f.challenge(t)

	// The code of the app and a recovery code together are refused, a wrong
	// recovery code is refused and leaves the challenge as it is.
	if res := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": challenge, "code": f.code(t, secret), "recovery_code": codes[0]}); res.status != 400 || res.body["error"] != "invalid_request" {
		t.Errorf("both: %d %s", res.status, res.raw)
	}
	if res := f.recoveryStep(t, challenge, "aaaaa-aaaaa"); res.status != 401 || res.body["error"] != "invalid_code" {
		t.Errorf("wrong: %d %s", res.status, res.raw)
	}
	if f.sessions(t, false) != before {
		t.Fatal("a wrong code started a session")
	}
	done := f.recoveryStep(t, challenge, codes[0])
	if done.status != 200 || done.body["status"] != "authenticated" || done.body["refresh_token"] == nil {
		t.Fatalf("%d %s", done.status, done.raw)
	}
	if !slices.Equal(amrOf(t, done), []any{"pwd", "otp", "mfa"}) {
		t.Errorf("amr %v", amrOf(t, done))
	}
	// The code is used up: not for another sign-in, and the challenge is gone.
	if res := f.recoveryStep(t, f.challenge(t), codes[0]); res.status != 401 || res.body["error"] != "invalid_code" {
		t.Errorf("reused code: %d %s", res.status, res.raw)
	}
	if res := f.recoveryStep(t, challenge, codes[1]); res.status != 400 || res.body["error"] != "invalid_challenge" {
		t.Errorf("reused challenge: %d %s", res.status, res.raw)
	}
	// Typed with spaces and capitals, in the field of the app's code too.
	typed := strings.ToUpper(strings.ReplaceAll(codes[2], "-", " "))
	if res := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": f.challenge(t), "code": typed}); res.status != 200 || res.body["status"] != "authenticated" {
		t.Errorf("typed: %d %s", res.status, res.raw)
	}

	// The use is in the audit log with the number of codes left, and it is told.
	var uses []audit.Stored
	for _, e := range f.events(t, "acme") {
		if e.Action == "user.mfa_recovery_use" {
			uses = append(uses, e)
		}
	}
	if len(uses) != 2 || uses[0].Outcome != audit.Success || uses[0].Details["codes_left"] != float64(9) || uses[1].Details["codes_left"] != float64(8) ||
		uses[0].Actor.ID != directory.UUIDString(f.ada.ID) || uses[0].Target.ID != directory.UUIDString(f.ada.ID) {
		t.Fatalf("events %+v", uses)
	}
	if wrong := slices.IndexFunc(f.events(t, "acme"), func(e audit.Stored) bool {
		return e.Action == "user.mfa_verify" && e.Outcome == audit.Failure
	}); wrong < 0 {
		t.Error("a wrong recovery code is not audited as a failed second step")
	}
	notices := f.inbox.Messages(t)
	var told int
	for _, m := range notices {
		if strings.Contains(m.Data, "recovery code was used") {
			told++
		}
	}
	if told != 2 {
		t.Errorf("%d notices of %d", told, len(notices))
	}
	// No code is in the log or the audit trail.
	raw := f.logs.String()
	for _, e := range f.events(t, "acme") {
		raw += e.Action + " " + string(mustJSON(t, e.Details))
	}
	for _, c := range codes {
		if strings.Contains(strings.ToLower(raw), strings.ReplaceAll(c, "-", "")) || strings.Contains(raw, c) {
			t.Errorf("the code %s is in the log or the audit trail", c)
		}
	}
}

func TestOneRecoveryCodeWinsAtOnce(t *testing.T) {
	f := newFixture(t)
	_, _, codes := f.withRecoveryCodes(t)
	const racers = 4
	// Only one challenge is open for a user, so the racers share it: the code
	// and the challenge are both used up by one of them.
	challenge := f.challenge(t)
	results := make([]response, racers)
	var wg sync.WaitGroup
	for i := range racers {
		wg.Go(func() { results[i] = f.recoveryStep(t, challenge, codes[0]) })
	}
	wg.Wait()
	won := 0
	for _, res := range results {
		if res.body["status"] == "authenticated" {
			won++
		} else if res.status != 401 && res.status != 429 && res.body["error"] != "invalid_challenge" {
			t.Errorf("%d %s", res.status, res.raw)
		}
	}
	if won != 1 {
		t.Fatalf("the code won %d times", won)
	}
}

func TestWrongRecoveryCodesLockOut(t *testing.T) {
	f := newFixture(t)
	secret, _, codes := f.withRecoveryCodes(t)
	challenge := f.challenge(t)
	for i := range ratelimit.TOTP.User.Max {
		if res := f.recoveryStep(t, challenge, "aaaaa-aaaaa"); res.status != 401 {
			t.Fatalf("attempt %d: %d %s", i+1, res.status, res.raw)
		}
	}
	res := f.recoveryStep(t, challenge, codes[0])
	if res.status != 429 || res.body["error"] != "too_many_attempts" || res.header.Get("Retry-After") == "" {
		t.Fatalf("right code over the limit: %d %s", res.status, res.raw)
	}
	// The same limit holds for the code of the app.
	if res := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": challenge, "code": f.code(t, secret)}); res.status != 429 {
		t.Errorf("app code over the limit: %d %s", res.status, res.raw)
	}
	if n := f.count(t, "SELECT count(*) FROM mfa_recovery_codes"); n != 10 {
		t.Errorf("%d codes left, a refused code was used", n)
	}
}

func TestRegeneratingRecoveryCodes(t *testing.T) {
	f := newFixture(t)
	secret, sid, codes := f.withRecoveryCodes(t)
	path := "/t/acme/mfa/recovery-codes"
	regenerate := func(extra map[string]any) response {
		body := map[string]any{"session_id": sid}
		for k, v := range extra {
			body[k] = v
		}
		return f.post(t, path, "backend", ada(body))
	}
	// The password alone is not enough, and neither is a code without it.
	if res := regenerate(nil); res.status != 400 || res.body["error"] != "invalid_request" {
		t.Errorf("no code: %d %s", res.status, res.raw)
	}
	if res := regenerate(map[string]any{"code": wrongCode(t, secret)}); res.status != 401 || res.body["error"] != "invalid_code" {
		t.Errorf("wrong code: %d %s", res.status, res.raw)
	}
	if res := f.post(t, path, "backend", map[string]any{"login": "ada", "password": "wrong", "session_id": sid, "code": f.code(t, secret)}); res.status != 401 {
		t.Errorf("wrong password: %d %s", res.status, res.raw)
	}
	if res := regenerate(map[string]any{"code": f.code(t, secret), "session_id": "no-such-session"}); res.status != 401 || res.body["error"] != "invalid_session" {
		t.Errorf("wrong session: %d %s", res.status, res.raw)
	}
	if n := f.count(t, "SELECT count(*) FROM mfa_recovery_codes"); n != 10 {
		t.Fatalf("a refused request changed the codes: %d", n)
	}
	// With the code of the app: new codes, the old ones are void.
	res := regenerate(map[string]any{"code": f.code(t, secret)})
	list, _ := res.body["recovery_codes"].([]any)
	if res.status != 200 || len(list) != 10 {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if got := f.recoveryStep(t, f.challenge(t), codes[0]); got.status != 401 {
		t.Errorf("an old code: %d %s", got.status, got.raw)
	}
	// With a recovery code as the current factor.
	fresh := list[0].(string)
	again := regenerate(map[string]any{"code": list[1].(string)})
	if again.status != 200 {
		t.Fatalf("with a recovery code: %d %s", again.status, again.raw)
	}
	if got := f.recoveryStep(t, f.challenge(t), fresh); got.status != 401 {
		t.Errorf("a voided code: %d %s", got.status, got.raw)
	}
	if n := f.count(t, "SELECT count(*) FROM mfa_recovery_codes"); n != 10 {
		t.Errorf("%d codes", n)
	}
	var seen []string
	for _, e := range f.events(t, "acme") {
		if strings.HasPrefix(e.Action, "user.mfa_recovery") {
			seen = append(seen, e.Action+"/"+e.Outcome)
		}
	}
	want := []string{"user.mfa_recovery_regenerate/failure", "user.mfa_recovery_regenerate/failure", "user.mfa_recovery_regenerate/failure", "user.mfa_recovery_regenerate/success", "user.mfa_recovery_use/success", "user.mfa_recovery_regenerate/success"}
	if !slices.Equal(seen, want) {
		t.Errorf("events %v, want %v", seen, want)
	}
	told := 0
	for _, m := range f.inbox.Messages(t) {
		if strings.Contains(m.Data, "New recovery codes were made") {
			told++
		}
	}
	if told != 2 {
		t.Errorf("%d notices of regeneration", told)
	}
}

// Recovery codes live and die with the factor, and they are not the proof that
// sets up a new first factor under the policy required.
func TestRecoveryCodesEndWithTheFactorAndProveNothingElse(t *testing.T) {
	f := newFixture(t)
	secret, sid, codes := f.withRecoveryCodes(t)
	res := f.post(t, "/t/acme/mfa/remove", "backend", ada(map[string]any{"session_id": sid, "code": codes[0]}))
	if res.status != http.StatusNoContent {
		t.Fatalf("remove with a recovery code: %d %s", res.status, res.raw)
	}
	if n := f.count(t, "SELECT count(*) FROM mfa_recovery_codes"); n != 0 {
		t.Fatalf("%d codes outlive the factor", n)
	}
	if res := f.post(t, "/t/acme/mfa/recovery-codes", "backend", ada(map[string]any{"session_id": sid, "code": codes[1]})); res.status != 409 || res.body["error"] != "mfa_not_enrolled" {
		t.Errorf("regenerate without a factor: %d %s", res.status, res.raw)
	}
	_ = secret
	// Under required, a user without a factor has to prove an enrolment code.
	// A recovery code, which the user may still hold, is not one.
	_, post := f.enrolling(t)
	for _, code := range []string{codes[1], strings.ReplaceAll(codes[1], "-", "")} {
		if res := post("/enroll", map[string]any{"enrolment_code": code}); res.status != 401 {
			t.Errorf("a recovery code as the enrolment code: %d %s", res.status, res.raw)
		}
	}
	if n := f.count(t, "SELECT count(*) FROM totp_factors"); n != 0 {
		t.Errorf("%d factors or enrolments exist", n)
	}
}

// The first factor under the policy required gives its recovery codes with the
// tokens, once.
func TestFirstFactorAnswersWithRecoveryCodes(t *testing.T) {
	f := newFixture(t)
	_, post := f.enrolling(t)
	enrolled := post("/enroll", map[string]any{"enrolment_code": f.adminCode(t)})
	secret, _ := enrolled.body["secret"].(string)
	done := post("/confirm", map[string]any{"enrolment_code": "", "code": f.code(t, secret)})
	list, _ := done.body["recovery_codes"].([]any)
	if done.status != 200 || done.body["status"] != "authenticated" || len(list) != 10 {
		t.Fatalf("%d %s", done.status, done.raw)
	}
	// They work, and a sign-in that is not the first one does not show them again.
	if got := f.recoveryStep(t, f.challenge(t), list[0].(string)); got.status != 200 || got.body["recovery_codes"] != nil {
		t.Errorf("%d %s", got.status, got.raw)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
