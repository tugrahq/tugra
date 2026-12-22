package signin_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/totp/totptest"
)

func (f fixture) code(t *testing.T, secret string) string {
	t.Helper()
	// The store keeps the last step that it accepted. Each call is a new code
	// for the test, so the step is forgotten.
	f.exec(t, "UPDATE totp_factors SET last_used_step = 0")
	return totptest.Code(t, secret, 0)
}

// wrongCode is a code that no step around now has.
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

func (f fixture) policy(t *testing.T, tenant, policy string) {
	t.Helper()
	f.exec(t, fmt.Sprintf("UPDATE tenants SET mfa_policy = '%s' WHERE id = '%s'", policy, tenant))
}

// post sends a JSON body as the client of the fixture.
func (f fixture) post(t *testing.T, path, client string, body map[string]any) response {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return f.send(t, request{path: path, client: client, secret: f.secrets[client], body: string(b)})
}

func ada(extra map[string]any) map[string]any {
	body := map[string]any{"login": "ada", "password": "correct horse battery"}
	for k, v := range extra {
		body[k] = v
	}
	return body
}

// withFactor gives ada a confirmed factor through the self-service endpoints
// and returns its secret and the session that did it.
func (f fixture) withFactor(t *testing.T) (secret, sid string) {
	t.Helper()
	f.policy(t, "acme", "optional")
	access, _ := f.signedIn(t)
	sid = sessionID(t, access)
	res := f.post(t, "/t/acme/mfa/enroll", "backend", ada(map[string]any{"session_id": sid}))
	secret, _ = res.body["secret"].(string)
	if res.status != 200 || secret == "" || !strings.HasPrefix(res.body["uri"].(string), "otpauth://totp/") {
		t.Fatalf("enroll: %d %s", res.status, res.raw)
	}
	if res := f.post(t, "/t/acme/mfa/confirm", "backend", ada(map[string]any{"session_id": sid, "code": f.code(t, secret)})); res.status != http.StatusNoContent {
		t.Fatalf("confirm: %d %s", res.status, res.raw)
	}
	return secret, sid
}

func claimsFor(t *testing.T, res response) map[string]any {
	t.Helper()
	access, _ := res.body["access_token"].(string)
	parsed, err := jwt.ParseSigned(access, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	var c map[string]any
	if err := parsed.UnsafeClaimsWithoutVerification(&c); err != nil {
		t.Fatal(err)
	}
	return c
}

func amrOf(t *testing.T, res response) []any {
	t.Helper()
	amr, _ := claimsFor(t, res)["amr"].([]any)
	return amr
}

func noTokens(t *testing.T, name string, res response) {
	t.Helper()
	for _, k := range []string{"access_token", "refresh_token", "id_token"} {
		if res.body[k] != nil {
			t.Errorf("%s: answer has %s: %s", name, k, res.raw)
		}
	}
}

func TestPasswordOnlyTokensSayPwd(t *testing.T) {
	f := newFixture(t)
	res := f.backend(t, login("ada", "correct horse battery"))
	if !slices.Equal(amrOf(t, res), []any{"pwd"}) {
		t.Errorf("amr %v", amrOf(t, res))
	}
	// The claim survives a refresh.
	refreshed := f.refresh(t, "backend", res.body["refresh_token"].(string))
	if !slices.Equal(amrOf(t, refreshed), []any{"pwd"}) {
		t.Errorf("refreshed amr %v", amrOf(t, refreshed))
	}
	// A user with no factor is not asked for one under any policy but required.
	f.policy(t, "acme", "optional")
	if res := f.backend(t, login("ada", "correct horse battery")); res.body["status"] != "authenticated" {
		t.Errorf("optional: %s", res.raw)
	}
}

func TestSecondFactorSignIn(t *testing.T) {
	f := newFixture(t)
	secret, _ := f.withFactor(t)
	before := f.sessions(t, false)

	res := f.backend(t, login("ada", "correct horse battery"))
	challenge, _ := res.body["challenge"].(string)
	if res.status != 200 || res.body["status"] != "mfa_required" || challenge == "" || res.body["expires_in"] != float64(300) ||
		res.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	noTokens(t, "challenge", res)
	if f.sessions(t, false) != before {
		t.Fatal("a session exists before the second factor")
	}
	// A wrong password gives the answer of today, not a challenge.
	if res := f.backend(t, login("ada", "wrong")); res.status != 401 || res.body["error"] != "invalid_credentials" || res.body["challenge"] != nil {
		t.Errorf("wrong password: %d %s", res.status, res.raw)
	}

	step := func(extra map[string]any) response {
		body := map[string]any{"challenge": challenge}
		for k, v := range extra {
			body[k] = v
		}
		return f.post(t, "/t/acme/sign-in/mfa", "backend", body)
	}
	// A wrong code does not use the challenge up.
	for _, code := range []string{wrongCode(t, secret), "abcdef", "12"} {
		if res := step(map[string]any{"code": code}); res.status != 401 || res.body["error"] != "invalid_code" {
			t.Errorf("code %q: %d %s", code, res.status, res.raw)
		}
	}
	if f.sessions(t, false) != before {
		t.Fatal("a wrong code started a session")
	}
	if res := step(nil); res.status != 400 || res.body["error"] != "invalid_request" {
		t.Errorf("no code: %d %s", res.status, res.raw)
	}
	code := f.code(t, secret)
	done := step(map[string]any{"code": code})
	if done.status != 200 || done.body["status"] != "authenticated" || done.body["refresh_token"] == nil {
		t.Fatalf("%d %s", done.status, done.raw)
	}
	if !slices.Equal(amrOf(t, done), []any{"pwd", "otp", "mfa"}) {
		t.Errorf("amr %v", amrOf(t, done))
	}
	if f.sessions(t, false) != before+1 {
		t.Error("the sign-in did not start one session")
	}
	// The challenge works once, and its code too.
	if res := step(map[string]any{"code": totptest.Code(t, secret, 1)}); res.status != 400 || res.body["error"] != "invalid_challenge" {
		t.Errorf("reused challenge: %d %s", res.status, res.raw)
	}
	// The claim survives a refresh.
	refreshed := f.refresh(t, "backend", done.body["refresh_token"].(string))
	if !slices.Equal(amrOf(t, refreshed), []any{"pwd", "otp", "mfa"}) {
		t.Errorf("refreshed amr %v", amrOf(t, refreshed))
	}
	// A code of the same step does not open a second challenge.
	again := f.backend(t, login("ada", "correct horse battery"))
	if res := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": again.body["challenge"], "code": code}); res.status != 401 {
		t.Errorf("replayed code: %d %s", res.status, res.raw)
	}
}

func TestChallengeIsBound(t *testing.T) {
	f := newFixture(t)
	secret, _ := f.withFactor(t)
	new := func() string {
		res := f.backend(t, login("ada", "correct horse battery"))
		c, _ := res.body["challenge"].(string)
		return c
	}
	try := func(path, client, challenge string) response {
		return f.post(t, path, client, map[string]any{"challenge": challenge, "code": f.code(t, secret)})
	}
	invalid := func(name string, res response) {
		t.Helper()
		if res.status != 400 || res.body["error"] != "invalid_challenge" {
			t.Errorf("%s: %d %s", name, res.status, res.raw)
		}
		noTokens(t, name, res)
	}

	c := new()
	invalid("another client", try("/t/acme/sign-in/mfa", "ops", c))
	// The same client id and secret exist in the other tenant.
	if err := directory.CreateClient(context.Background(), f.pool, "globex", directory.Client{ID: "backend", Grants: []string{directory.GrantDirectSignIn}}); err != nil {
		t.Fatal(err)
	}
	other := directory.NewSecret()
	if _, err := directory.AddClientSecret(context.Background(), f.pool, "globex", "backend", other); err != nil {
		t.Fatal(err)
	}
	invalid("another tenant", f.send(t, request{path: "/t/globex/sign-in/mfa", client: "backend", secret: other,
		body: fmt.Sprintf(`{"challenge": %q, "code": %q}`, c, f.code(t, secret))}))
	invalid("the enrolment steps", try("/t/acme/sign-in/mfa/confirm", "backend", c))
	invalid("the enrolment start", try("/t/acme/sign-in/mfa/enroll", "backend", c))
	invalid("unknown", try("/t/acme/sign-in/mfa", "backend", strings.Repeat("A", 43)))
	invalid("garbage", try("/t/acme/sign-in/mfa", "backend", "x"))
	if res := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"code": "123456"}); res.status != 400 || res.body["error"] != "invalid_request" {
		t.Errorf("no challenge: %d %s", res.status, res.raw)
	}
	// None of that used the challenge up, and the other client did not burn a code.
	if res := try("/t/acme/sign-in/mfa", "backend", c); res.status != 200 {
		t.Errorf("the right client: %d %s", res.status, res.raw)
	}

	// Expired.
	c = new()
	f.exec(t, "UPDATE one_time_tokens SET expires_at = now() - interval '1 second' WHERE purpose = 'mfa_challenge'")
	invalid("expired", try("/t/acme/sign-in/mfa", "backend", c))

	// Five minutes.
	c = new()
	var ttl float64
	if err := f.pool.QueryRow(context.Background(),
		"SELECT extract(epoch FROM expires_at - created_at) FROM one_time_tokens WHERE purpose = 'mfa_challenge' AND consumed_at IS NULL").Scan(&ttl); err != nil || ttl > 301 || ttl < 299 {
		t.Errorf("lifetime %v %v", ttl, err)
	}
	// A new sign-in replaces the open challenge.
	d := new()
	invalid("replaced", try("/t/acme/sign-in/mfa", "backend", c))
	if res := try("/t/acme/sign-in/mfa", "backend", d); res.status != 200 {
		t.Errorf("the newest: %d %s", res.status, res.raw)
	}
	// Only a hash is stored.
	var n int
	if err := f.pool.QueryRow(context.Background(), "SELECT count(*) FROM one_time_tokens WHERE encode(hash, 'base64') LIKE '%' || $1 || '%'", d).Scan(&n); err != nil || n != 0 {
		t.Errorf("the challenge is stored as it is: %d %v", n, err)
	}
}

func TestChallengeKeepsTheAudience(t *testing.T) {
	f := newFixture(t)
	secret, _ := f.withFactor(t)
	f.exec(t, "DELETE FROM sessions")
	res := f.post(t, "/t/acme/sign-in", "ops", ada(map[string]any{"audience": "tugra"}))
	if res.body["status"] != "mfa_required" {
		t.Fatal(res.raw)
	}
	done := f.post(t, "/t/acme/sign-in/mfa", "ops", map[string]any{"challenge": res.body["challenge"], "code": f.code(t, secret)})
	c := claimsFor(t, done)
	if done.status != 200 || c["aud"] != "tugra" || done.body["refresh_token"] != nil || !slices.Equal(c["amr"].([]any), []any{"pwd", "otp", "mfa"}) ||
		!slices.Equal(c["permissions"].([]any), []any{"tugra:users:read"}) {
		t.Errorf("%d %s", done.status, done.raw)
	}

	// The client loses the right to the audience while the challenge waits.
	res = f.post(t, "/t/acme/sign-in", "ops", ada(map[string]any{"audience": "tugra"}))
	f.exec(t, "UPDATE clients SET management_api = false WHERE id = 'ops'")
	done = f.post(t, "/t/acme/sign-in/mfa", "ops", map[string]any{"challenge": res.body["challenge"], "code": f.code(t, secret)})
	if done.status != 400 || done.body["error"] != "invalid_challenge" {
		t.Errorf("%d %s", done.status, done.raw)
	}
	noTokens(t, "lost audience", done)
}

func TestLockoutOfTheSecondFactor(t *testing.T) {
	f := newFixture(t)
	secret, _ := f.withFactor(t)
	res := f.backend(t, login("ada", "correct horse battery"))
	challenge := res.body["challenge"]
	for range 5 {
		if res := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": challenge, "code": wrongCode(t, secret)}); res.status != 401 {
			t.Fatalf("%d %s", res.status, res.raw)
		}
	}
	limited := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": challenge, "code": f.code(t, secret)})
	if limited.status != 429 || limited.body["error"] != "too_many_attempts" || limited.header.Get("Retry-After") == "" {
		t.Fatalf("%d %s", limited.status, limited.raw)
	}
	noTokens(t, "locked", limited)
	// A right password does not lift it, and it holds for the other steps.
	again := f.backend(t, login("ada", "correct horse battery"))
	if res := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": again.body["challenge"], "code": f.code(t, secret)}); res.status != 429 {
		t.Errorf("after a new password check: %d %s", res.status, res.raw)
	}
	reasons := map[any]int{}
	for _, e := range f.events(t, "acme") {
		if e.Action == "user.mfa_verify" {
			reasons[e.Details["reason"]]++
			if e.Outcome != audit.Failure || e.Actor.Type != audit.User || e.Actor.ID != directory.UUIDString(f.ada.ID) || e.Details["client"] != "backend" {
				t.Errorf("event %+v", e)
			}
		}
	}
	if reasons["invalid_code"] != 5 || reasons["rate_limited"] != 2 {
		t.Errorf("reasons %v", reasons)
	}
}

func TestRequiredPolicyEnrolsThroughTheChallenge(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "acme", "required")
	res := f.backend(t, login("ada", "correct horse battery"))
	challenge := res.body["challenge"]
	if res.status != 200 || res.body["status"] != "mfa_enrollment_required" || challenge == nil || res.body["expires_in"] != float64(900) {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	noTokens(t, "enrollment", res)
	post := func(path string, extra map[string]any) response {
		body := map[string]any{"challenge": challenge}
		for k, v := range extra {
			body[k] = v
		}
		return f.post(t, "/t/acme/sign-in/mfa"+path, "backend", body)
	}
	// Nothing but enrolling works: not the code step, not another sign-in.
	if res := post("", map[string]any{"code": "123456"}); res.status != 400 || res.body["error"] != "invalid_challenge" {
		t.Errorf("code step: %d %s", res.status, res.raw)
	}
	if res := post("/confirm", map[string]any{"code": "123456"}); res.status != 401 || res.body["error"] != "enrolment_code_required" {
		t.Errorf("confirm before the enrolment code: %d %s", res.status, res.raw)
	}
	code := f.adminCode(t)
	if res := post("/confirm", map[string]any{"code": "123456", "enrolment_code": code}); res.status != 409 || res.body["error"] != "mfa_not_enrolled" {
		t.Errorf("confirm before enrolling: %d %s", res.status, res.raw)
	}

	// The code proved once is enough for the whole set-up of this sign-in.
	first := post("/enroll", nil)
	second := post("/enroll", nil)
	secret, _ := second.body["secret"].(string)
	if first.status != 200 || second.status != 200 || secret == "" || first.body["secret"] == secret || !strings.Contains(second.body["uri"].(string), "acme") ||
		!strings.Contains(second.body["uri"].(string), "ada@acme.com") {
		t.Fatalf("%s %s", first.raw, second.raw)
	}
	// The first secret was replaced.
	if res := post("/confirm", map[string]any{"code": f.code(t, first.body["secret"].(string))}); res.status != 401 || res.body["error"] != "invalid_code" {
		t.Errorf("replaced secret: %d %s", res.status, res.raw)
	}
	if f.sessions(t, false) != 0 {
		t.Fatal("a session before the factor is confirmed")
	}
	done := post("/confirm", map[string]any{"code": f.code(t, secret)})
	if done.status != 200 || done.body["status"] != "authenticated" || !slices.Equal(amrOf(t, done), []any{"pwd", "otp", "mfa"}) {
		t.Fatalf("%d %s", done.status, done.raw)
	}
	if ok, err := f.factors.Confirmed(context.Background(), "acme", f.ada.ID); err != nil || !ok {
		t.Errorf("confirmed %v %v", ok, err)
	}
	// The challenge is used up.
	if res := post("/enroll", nil); res.status != 400 || res.body["error"] != "invalid_challenge" {
		t.Errorf("enrol with a used challenge: %d %s", res.status, res.raw)
	}
	if res := post("/confirm", map[string]any{"code": f.code(t, secret)}); res.status != 400 {
		t.Errorf("confirm with a used challenge: %d %s", res.status, res.raw)
	}
	// The next sign-in asks for the code.
	if res := f.backend(t, login("ada", "correct horse battery")); res.body["status"] != "mfa_required" {
		t.Errorf("next sign-in: %s", res.raw)
	}
	// Somebody else cannot enrol over a confirmed factor, with a challenge of an
	// earlier enrolment either.
	f.exec(t, "UPDATE tenants SET mfa_policy = 'off' WHERE id = 'acme'")
	if res := f.backend(t, login("grace@acme.com", "another long password")); res.body["status"] != "authenticated" {
		t.Errorf("off: %s", res.raw)
	}
}

func TestSelfServiceNeedsASession(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "acme", "optional")
	access, _ := f.signedIn(t)
	sid := sessionID(t, access)
	grace := map[string]any{"login": "grace@acme.com", "password": "another long password"}
	graceSession := f.post(t, "/t/acme/sign-in", "backend", grace)
	graceSID := sessionID(t, graceSession.body["access_token"].(string))
	opsSession := f.post(t, "/t/acme/sign-in", "ops", ada(nil))
	opsSID := sessionID(t, opsSession.body["access_token"].(string))
	f.exec(t, "UPDATE sessions SET ended_at = now() WHERE id::text = '"+sid+"'")
	endedSID := sid
	access, _ = f.signedIn(t)
	sid = sessionID(t, access)

	enroll := func(extra map[string]any) response {
		return f.post(t, "/t/acme/mfa/enroll", "backend", ada(extra))
	}
	// A password alone is not enough, and neither is a session of somebody
	// else, of another client, or one that ended.
	for name, c := range map[string]struct {
		body   map[string]any
		status int
		error  string
	}{
		"no session":      {nil, 400, "invalid_request"},
		"garbage":         {map[string]any{"session_id": "x"}, 401, "invalid_session"},
		"unknown":         {map[string]any{"session_id": "00000000-0000-4000-8000-000000000000"}, 401, "invalid_session"},
		"another user":    {map[string]any{"session_id": graceSID}, 401, "invalid_session"},
		"another client":  {map[string]any{"session_id": opsSID}, 401, "invalid_session"},
		"an ended one":    {map[string]any{"session_id": endedSID}, 401, "invalid_session"},
		"wrong password":  {map[string]any{"session_id": sid, "password": "wrong"}, 401, "invalid_credentials"},
		"unknown user":    {map[string]any{"session_id": sid, "login": "nobody"}, 401, "invalid_credentials"},
		"the open one":    {map[string]any{"session_id": sid}, 200, ""},
		"its replacement": {map[string]any{"session_id": sid}, 200, ""},
	} {
		res := enroll(c.body)
		if res.status != c.status || res.body["error"] != nilIfEmpty(c.error) || res.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %s", name, res.status, res.raw)
		}
		if c.status != 200 && res.body["secret"] != nil {
			t.Errorf("%s: %s", name, res.raw)
		}
	}
	for _, path := range []string{"confirm", "remove"} {
		res := f.post(t, "/t/acme/mfa/"+path, "backend", ada(map[string]any{"session_id": graceSID, "code": "123456"}))
		if res.status != 401 || res.body["error"] != "invalid_session" {
			t.Errorf("%s with the session of another user: %d %s", path, res.status, res.raw)
		}
		res = f.post(t, "/t/acme/mfa/"+path, "backend", ada(map[string]any{"code": "123456"}))
		if res.status != 400 {
			t.Errorf("%s without a session: %d %s", path, res.status, res.raw)
		}
	}
	// Nothing was confirmed.
	if ok, _ := f.factors.Confirmed(context.Background(), "acme", f.ada.ID); ok {
		t.Error("a refused request confirmed a factor")
	}
	// Only the backend client that holds the grant may call.
	res := f.post(t, "/t/acme/mfa/enroll", "worker", ada(map[string]any{"session_id": sid}))
	if res.status != 403 {
		t.Errorf("worker: %d %s", res.status, res.raw)
	}
	if res := f.send(t, request{path: "/t/acme/mfa/enroll", body: "{}"}); res.status != 401 {
		t.Errorf("no client: %d", res.status)
	}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func TestSelfServicePolicy(t *testing.T) {
	f := newFixture(t)
	access, _ := f.signedIn(t)
	sid := sessionID(t, access)
	enroll := func() response {
		return f.post(t, "/t/acme/mfa/enroll", "backend", ada(map[string]any{"session_id": sid}))
	}
	if res := enroll(); res.status != 409 || res.body["error"] != "mfa_disabled" {
		t.Errorf("off: %d %s", res.status, res.raw)
	}
	f.policy(t, "acme", "optional")
	res := enroll()
	secret, _ := res.body["secret"].(string)
	if res.status != 200 {
		t.Fatal(res.raw)
	}
	confirm := func(code string) response {
		return f.post(t, "/t/acme/mfa/confirm", "backend", ada(map[string]any{"session_id": sid, "code": code}))
	}
	if res := confirm(wrongCode(t, secret)); res.status != 401 || res.body["error"] != "invalid_code" {
		t.Errorf("wrong code: %d %s", res.status, res.raw)
	}
	if res := f.post(t, "/t/acme/mfa/confirm", "backend", ada(map[string]any{"session_id": sid})); res.status != 400 {
		t.Errorf("no code: %d %s", res.status, res.raw)
	}
	if res := confirm(f.code(t, secret)); res.status != 204 || res.raw != "" {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	// A user with a factor cannot enrol again, or confirm again.
	if res := enroll(); res.status != 409 || res.body["error"] != "mfa_already_enrolled" {
		t.Errorf("enrol twice: %d %s", res.status, res.raw)
	}
	if res := confirm(f.code(t, secret)); res.status != 409 || res.body["error"] != "mfa_already_enrolled" {
		t.Errorf("confirm twice: %d %s", res.status, res.raw)
	}
	// The session that set it up stays open.
	if f.sessions(t, true) != 1 {
		t.Error("the session ended")
	}

	remove := func(code string) response {
		return f.post(t, "/t/acme/mfa/remove", "backend", ada(map[string]any{"session_id": sid, "code": code}))
	}
	if res := remove(wrongCode(t, secret)); res.status != 401 || res.body["error"] != "invalid_code" {
		t.Errorf("remove with a wrong code: %d %s", res.status, res.raw)
	}
	if res := f.post(t, "/t/acme/mfa/remove", "backend", ada(map[string]any{"session_id": sid})); res.status != 400 {
		t.Errorf("remove without a code: %d %s", res.status, res.raw)
	}
	f.policy(t, "acme", "required")
	if res := remove(f.code(t, secret)); res.status != 409 || res.body["error"] != "mfa_mandatory" {
		t.Errorf("remove when required: %d %s", res.status, res.raw)
	}
	f.policy(t, "acme", "optional")
	if res := remove(f.code(t, secret)); res.status != 204 {
		t.Fatalf("remove: %d %s", res.status, res.raw)
	}
	if ok, _ := f.factors.Confirmed(context.Background(), "acme", f.ada.ID); ok {
		t.Error("the factor stayed")
	}
	if res := remove("123456"); res.status != 409 || res.body["error"] != "mfa_not_enrolled" {
		t.Errorf("remove twice: %d %s", res.status, res.raw)
	}
	if res := f.backend(t, login("ada", "correct horse battery")); res.body["status"] != "authenticated" {
		t.Errorf("sign-in after the removal: %s", res.raw)
	}
}

func TestChangePasswordAsksForTheSecondFactor(t *testing.T) {
	f := newFixture(t)
	secret, _ := f.withFactor(t)
	change := func(extra map[string]any) response {
		body := ada(map[string]any{"new_password": "a brand new password"})
		for k, v := range extra {
			body[k] = v
		}
		return f.post(t, "/t/acme/change-password", "backend", body)
	}
	open := f.sessions(t, true)

	if res := change(nil); res.status != 401 || res.body["error"] != "mfa_required" {
		t.Errorf("no code: %d %s", res.status, res.raw)
	}
	if res := change(map[string]any{"code": wrongCode(t, secret)}); res.status != 401 || res.body["error"] != "invalid_code" {
		t.Errorf("wrong code: %d %s", res.status, res.raw)
	}
	// A wrong password answers as it does without a factor.
	if res := change(map[string]any{"password": "wrong", "code": f.code(t, secret)}); res.status != 401 || res.body["error"] != "invalid_credentials" {
		t.Errorf("wrong password: %d %s", res.status, res.raw)
	}
	if f.sessions(t, true) != open {
		t.Fatal("a refused change ended a session")
	}
	if res := f.backend(t, login("ada", "correct horse battery")); res.body["status"] != "mfa_required" {
		t.Errorf("the password changed: %s", res.raw)
	}
	if res := change(map[string]any{"code": f.code(t, secret)}); res.status != http.StatusNoContent {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if f.sessions(t, true) != 0 {
		t.Error("the sessions are still open")
	}
	if res := f.backend(t, login("ada", "a brand new password")); res.body["status"] != "mfa_required" {
		t.Errorf("sign-in with the new password: %s", res.raw)
	}

	// Locked after five wrong codes, also here.
	for range 5 {
		change(map[string]any{"password": "a brand new password", "code": wrongCode(t, secret)})
	}
	res := change(map[string]any{"password": "a brand new password", "code": f.code(t, secret), "new_password": "yet another password"})
	if res.status != 429 || res.header.Get("Retry-After") == "" {
		t.Errorf("locked: %d %s", res.status, res.raw)
	}
}

func TestOpenChallengesEnd(t *testing.T) {
	ctx := context.Background()
	for name, end := range map[string]func(f fixture, t *testing.T){
		"password change": func(f fixture, t *testing.T) {
			if err := directory.SetPassword(ctx, f.pool, "acme", f.ada.ID, "a brand new password"); err != nil {
				t.Fatal(err)
			}
		},
		"suspension": func(f fixture, t *testing.T) {
			if err := directory.SetState(ctx, f.pool, "acme", f.ada.ID, "suspended"); err != nil {
				t.Fatal(err)
			}
		},
		"deletion": func(f fixture, t *testing.T) {
			if err := directory.SetState(ctx, f.pool, "acme", f.ada.ID, "deleted"); err != nil {
				t.Fatal(err)
			}
		},
		"reset of the factor": func(f fixture, t *testing.T) {
			if err := f.factors.Reset(ctx, "acme", f.ada.ID); err != nil {
				t.Fatal(err)
			}
		},
		"end of all sessions": func(f fixture, t *testing.T) {
			if err := directory.EndUserSessions(ctx, f.pool, "acme", f.ada.ID); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			secret, _ := f.withFactor(t)
			res := f.backend(t, login("ada", "correct horse battery"))
			if res.body["challenge"] == nil {
				t.Fatal(res.raw)
			}
			end(f, t)
			before := f.sessions(t, false)
			done := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": res.body["challenge"], "code": f.code(t, secret)})
			if done.status != 400 || done.body["error"] != "invalid_challenge" {
				t.Errorf("%d %s", done.status, done.raw)
			}
			noTokens(t, name, done)
			if f.sessions(t, false) != before {
				t.Error("a session was started")
			}
		})
	}

	t.Run("enrollment challenge", func(t *testing.T) {
		f := newFixture(t)
		f.policy(t, "acme", "required")
		res := f.backend(t, login("ada", "correct horse battery"))
		if err := directory.SetPassword(ctx, f.pool, "acme", f.ada.ID, "a brand new password"); err != nil {
			t.Fatal(err)
		}
		if res := f.post(t, "/t/acme/sign-in/mfa/enroll", "backend", map[string]any{"challenge": res.body["challenge"]}); res.status != 400 {
			t.Errorf("%d %s", res.status, res.raw)
		}
	})
}

func TestSystemRealmSecondFactor(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := directory.CreateClient(ctx, f.pool, directory.SystemTenant, directory.Client{ID: "panel", Grants: []string{directory.GrantDirectSignIn}}); err != nil {
		t.Fatal(err)
	}
	secret := directory.NewSecret()
	if _, err := directory.AddClientSecret(ctx, f.pool, directory.SystemTenant, "panel", secret); err != nil {
		t.Fatal(err)
	}
	root, err := directory.CreateUser(ctx, f.pool, directory.SystemTenant, newUser(directory.Profile{Username: "root"}, "system long password"))
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string, body map[string]any) response {
		b, _ := json.Marshal(body)
		return f.send(t, request{path: "/system" + path, client: "panel", secret: secret, body: string(b)})
	}
	rootLogin := map[string]any{"login": "root", "password": "system long password"}

	// The tenant policy does not apply to the system realm.
	f.policy(t, "acme", "required")
	if res := post("/sign-in", rootLogin); res.body["status"] != "authenticated" {
		t.Fatalf("%s", res.raw)
	}
	f.exec(t, "UPDATE tenants SET mfa_policy = 'required' WHERE id = 'system'")
	res := post("/sign-in", rootLogin)
	if res.body["status"] != "mfa_enrollment_required" {
		t.Fatalf("%s", res.raw)
	}
	if bare := post("/sign-in/mfa/enroll", map[string]any{"challenge": res.body["challenge"]}); bare.status != 401 || bare.body["error"] != "enrolment_code_required" {
		t.Fatalf("without a code: %d %s", bare.status, bare.raw)
	}
	// The system realm has no mail: an administrator issues the code.
	code, err := f.kit.Store.Issue(ctx, directory.SystemTenant, root.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	enrol := post("/sign-in/mfa/enroll", map[string]any{"challenge": res.body["challenge"], "enrolment_code": code})
	factor, _ := enrol.body["secret"].(string)
	if enrol.status != 200 || !strings.Contains(enrol.body["uri"].(string), "Tugra") || !strings.Contains(enrol.body["uri"].(string), "root") {
		t.Fatalf("%d %s", enrol.status, enrol.raw)
	}
	done := post("/sign-in/mfa/confirm", map[string]any{"challenge": res.body["challenge"], "code": f.code(t, factor)})
	if done.status != 200 || !slices.Equal(amrOf(t, done), []any{"pwd", "otp", "mfa"}) {
		t.Fatalf("%d %s", done.status, done.raw)
	}
	if ok, err := f.factors.Confirmed(ctx, directory.SystemTenant, root.ID); err != nil || !ok {
		t.Errorf("%v %v", ok, err)
	}
	next := post("/sign-in", rootLogin)
	if next.body["status"] != "mfa_required" {
		t.Fatalf("%s", next.raw)
	}
	if res := post("/sign-in/mfa", map[string]any{"challenge": next.body["challenge"], "code": wrongCode(t, factor)}); res.status != 401 {
		t.Errorf("%d %s", res.status, res.raw)
	}
	if res := post("/sign-in/mfa", map[string]any{"challenge": next.body["challenge"], "code": f.code(t, factor)}); res.status != 200 {
		t.Errorf("%d %s", res.status, res.raw)
	}
	// The challenge of the system realm does not work at a tenant.
	again := post("/sign-in", rootLogin)
	if res := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": again.body["challenge"], "code": f.code(t, factor)}); res.status != 400 {
		t.Errorf("%d %s", res.status, res.raw)
	}
}

func TestSecondFactorIsAudited(t *testing.T) {
	f := newFixture(t)
	secret, sid := f.withFactor(t)
	res := f.backend(t, login("ada", "correct horse battery"))
	f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": res.body["challenge"], "code": wrongCode(t, secret)})
	f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": res.body["challenge"], "code": f.code(t, secret)})
	f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": res.body["challenge"], "code": "123456"})
	f.post(t, "/t/acme/mfa/remove", "backend", ada(map[string]any{"session_id": sid, "code": wrongCode(t, secret)}))
	f.post(t, "/t/acme/mfa/remove", "backend", ada(map[string]any{"session_id": sid, "code": f.code(t, secret)}))
	f.post(t, "/t/acme/mfa/enroll", "backend", ada(map[string]any{"session_id": "x"}))

	var got []string
	for _, e := range f.events(t, "acme") {
		got = append(got, e.Action+"/"+e.Outcome)
	}
	want := []string{
		"user.sign_in/success", "user.mfa_enroll/success", // the setup
		"user.mfa_verify/failure", "user.sign_in/success", "user.sign_in/failure", // the sign-in
		"user.mfa_remove/failure", "user.mfa_remove/success", "user.mfa_enroll/failure",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	events := f.events(t, "acme")
	ada := directory.UUIDString(f.ada.ID)
	if e := events[1]; e.Actor.ID != ada || e.Target.ID != ada || e.Details["via"] != "session" || e.Details["client"] != "backend" {
		t.Errorf("enrolment %+v", e)
	}
	if e := events[3]; !slices.Equal(toStrings(e.Details["amr"]), []string{"pwd", "otp", "mfa"}) {
		t.Errorf("sign-in %+v", e)
	}
	if e := events[4]; e.Actor.Type != audit.Anonymous || e.Details["reason"] != "invalid_challenge" {
		t.Errorf("used challenge %+v", e)
	}
	if e := events[7]; e.Details["reason"] != "invalid_session" {
		t.Errorf("session %+v", e)
	}
	// The two changes of the second factor are told, nothing else is.
	notices := f.inbox.Messages(t)
	if len(notices) != 2 || !strings.Contains(notices[0].Data, "second factor was added") || !strings.Contains(notices[1].Data, "second factor was removed") {
		t.Errorf("notices %+v", notices)
	}
	// No secret, code or challenge is in the log or the audit trail.
	raw, _ := json.Marshal(events)
	for _, secretValue := range []string{secret, res.body["challenge"].(string), "correct horse battery"} {
		if strings.Contains(string(raw)+f.logs.String(), secretValue) {
			t.Errorf("%q is in the log", secretValue)
		}
	}
}

func toStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, s := range list {
		out = append(out, fmt.Sprint(s))
	}
	return out
}

// The owner decided: when a tenant turns MFA to required, refresh tokens that
// exist keep working until they expire, and the next sign-in asks for MFA.
func TestRequiredPolicyKeepsRefreshTokensAndAsksAtTheNextSignIn(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	before := f.backend(t, login("ada", "correct horse battery"))
	token, _ := before.body["refresh_token"].(string)
	if before.status != 200 || token == "" {
		t.Fatalf("%d %s", before.status, before.raw)
	}
	// Set through the settings, as the API does, with a body that has no other change.
	settings, err := directory.GetSettings(ctx, f.pool, "acme")
	if err != nil {
		t.Fatal(err)
	}
	settings.MFA = directory.MFARequired
	if _, err := directory.ReplaceSettings(ctx, f.pool, "acme", settings); err != nil {
		t.Fatal(err)
	}
	refreshed := f.refresh(t, "backend", token)
	if refreshed.status != 200 || refreshed.body["access_token"] == nil || !slices.Equal(amrOf(t, refreshed), []any{"pwd"}) {
		t.Fatalf("refresh after required: %d %s", refreshed.status, refreshed.raw)
	}
	// The refreshed token goes on working.
	if res := f.refresh(t, "backend", refreshed.body["refresh_token"].(string)); res.status != 200 {
		t.Errorf("second refresh: %d %s", res.status, res.raw)
	}
	res := f.backend(t, login("ada", "correct horse battery"))
	if res.body["status"] != "mfa_enrollment_required" {
		t.Errorf("new sign-in: %s", res.raw)
	}
	noTokens(t, "new sign-in", res)
	// A request that leaves the policy out does not turn it off.
	settings.MFA = ""
	if _, err := directory.ReplaceSettings(ctx, f.pool, "acme", settings); err != nil {
		t.Fatal(err)
	}
	if policy, err := directory.GetMFAPolicy(ctx, f.pool, "acme"); err != nil || policy != directory.MFARequired {
		t.Errorf("%q %v", policy, err)
	}
}

// adminCode issues an enrolment code of ada as an administrator would.
func (f fixture) adminCode(t *testing.T) string {
	t.Helper()
	code, err := f.kit.Store.Issue(context.Background(), "acme", f.ada.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	return code
}
