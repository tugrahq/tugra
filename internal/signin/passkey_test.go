package signin_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/passkey/passkeytest"
)

var bg = context.Background()

// withPasskey registers a passkey for ada.
func (f fixture) withPasskey(t *testing.T, a *passkeytest.Authenticator) {
	t.Helper()
	options, token, err := f.passkeys.Begin(bg, "acme", f.ada.ID, "ada", "Ada")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.passkeys.Finish(bg, "acme", f.ada.ID, token, "Key", a.Create(options)); err != nil {
		t.Fatal(err)
	}
}

// ceremony starts a sign-in with a passkey and returns the answer of a.
func (f fixture) passkeyAnswer(t *testing.T, a *passkeytest.Authenticator) map[string]any {
	t.Helper()
	res := f.post(t, "/t/acme/sign-in/passkey/options", "backend", map[string]any{})
	if res.status != 200 {
		t.Fatalf("options: %d %s", res.status, res.raw)
	}
	options, _ := json.Marshal(res.body["options"])
	return map[string]any{"ceremony": res.body["ceremony"], "credential": json.RawMessage(a.Get(options))}
}

func (f fixture) passkeySignIn(t *testing.T, answer map[string]any) response {
	t.Helper()
	return f.post(t, "/t/acme/sign-in/passkey", "backend", map[string]any{"passkey": answer})
}

func TestSignInWithAPasskey(t *testing.T) {
	f := newFixture(t)
	a := passkeytest.New(publicURL)
	f.withPasskey(t, a)
	res := f.passkeySignIn(t, f.passkeyAnswer(t, a))
	if res.status != 200 || res.body["status"] != "authenticated" || res.body["refresh_token"] == nil {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if !slices.Equal(amrOf(t, res), []any{"hwk", "user", "mfa"}) {
		t.Errorf("amr %v", amrOf(t, res))
	}
	if !slices.Contains(actions(f.events(t, "acme")), "passkey.sign_in/success") {
		t.Errorf("not audited: %v", actions(f.events(t, "acme")))
	}
	// The ceremony works once, and the answer of another origin does not.
	answer := f.passkeyAnswer(t, a)
	if res := f.passkeySignIn(t, answer); res.status != 200 {
		t.Fatalf("again: %d %s", res.status, res.raw)
	}
	if res := f.passkeySignIn(t, answer); res.status != 401 || res.body["error"] != "invalid_credentials" {
		t.Errorf("replay: %d %s", res.status, res.raw)
	}
	evil := *a
	evil.Origin = "https://evil.example.com"
	if res := f.passkeySignIn(t, f.passkeyAnswer(t, &evil)); res.status != 401 {
		t.Errorf("wrong origin: %d %s", res.status, res.raw)
	}
	// Wrong shape and wrong client.
	if res := f.post(t, "/t/acme/sign-in/passkey", "backend", map[string]any{}); res.status != 400 {
		t.Errorf("empty: %d %s", res.status, res.raw)
	}
	if res := f.post(t, "/t/acme/sign-in/passkey", "worker", map[string]any{"passkey": answer}); res.status == 200 {
		t.Errorf("worker: %d", res.status)
	}
	if res := f.post(t, "/t/acme/sign-in/passkey", "backend", map[string]any{"passkey": answer, "audience": "nope"}); res.status != 400 {
		t.Errorf("audience: %d %s", res.status, res.raw)
	}
	// A passkey of acme is unknown in globex.
	other := f.post(t, "/t/globex/sign-in/passkey/options", "backend", map[string]any{})
	if other.status == 200 {
		t.Errorf("globex client: %d", other.status)
	}
}

func TestPasskeyWithoutUserVerificationNeedsASecondStep(t *testing.T) {
	f := newFixture(t)
	a := passkeytest.New(publicURL)
	a.Flags = 0 // present, not verified
	f.withFactor(t)
	f.withPasskey(t, a)
	// With a factor, the code follows (below). Without one and no policy, the
	// passkey is the sign-in, as hwk.
	f.exec(t, "DELETE FROM totp_factors")
	res := f.passkeySignIn(t, f.passkeyAnswer(t, a))
	if res.status != 200 || !slices.Equal(amrOf(t, res), []any{"hwk"}) {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	// Under the required policy it is not enough, and enrolment follows.
	f.exec(t, "DELETE FROM totp_factors")
	f.policy(t, "acme", "required")
	res = f.passkeySignIn(t, f.passkeyAnswer(t, a))
	if res.status != 200 || res.body["status"] != "mfa_enrollment_required" {
		t.Fatalf("required: %d %s", res.status, res.raw)
	}
	noTokens(t, "required", res)
	// With a TOTP factor the code follows the passkey.
	f.policy(t, "acme", "optional")
	f.exec(t, "DELETE FROM passkeys")
	secret, _ := f.withFactor(t)
	f.withPasskey(t, a)
	res = f.passkeySignIn(t, f.passkeyAnswer(t, a))
	if res.status != 200 || res.body["status"] != "mfa_required" {
		t.Fatalf("totp: %d %s", res.status, res.raw)
	}
	if res.body["passkey"] == true {
		t.Error("a passkey is offered after a passkey")
	}
	done := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": res.body["challenge"], "code": f.code(t, secret)})
	if done.status != 200 || !slices.Equal(amrOf(t, done), []any{"hwk", "otp", "mfa"}) {
		t.Fatalf("%d %s", done.status, done.raw)
	}
	// Options for a second passkey are refused after a passkey.
	res = f.passkeySignIn(t, f.passkeyAnswer(t, a))
	if r := f.post(t, "/t/acme/sign-in/mfa/passkey", "backend", map[string]any{"challenge": res.body["challenge"]}); r.status != 409 {
		t.Errorf("passkey after passkey: %d %s", r.status, r.raw)
	}
}

func TestPasskeyAsTheSecondFactor(t *testing.T) {
	f := newFixture(t)
	a := passkeytest.New(publicURL)
	f.withPasskey(t, a)
	// The password is the first step, the passkey is the challenge.
	res := f.backend(t, login("ada", "correct horse battery"))
	if res.status != 200 || res.body["status"] != "mfa_required" || res.body["passkey"] != true {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	noTokens(t, "password", res)
	challenge := res.body["challenge"]
	opt := f.post(t, "/t/acme/sign-in/mfa/passkey", "backend", map[string]any{"challenge": challenge})
	if opt.status != 200 {
		t.Fatalf("%d %s", opt.status, opt.raw)
	}
	options, _ := json.Marshal(opt.body["options"])
	answer := map[string]any{"ceremony": opt.body["ceremony"], "credential": json.RawMessage(a.Get(options))}
	// Another client cannot use the challenge.
	if r := f.post(t, "/t/acme/sign-in/mfa", "ops", map[string]any{"challenge": challenge, "passkey": answer}); r.status != 400 {
		t.Errorf("other client: %d %s", r.status, r.raw)
	}
	// A passkey of nobody known does not finish it, and a wrong shape is refused.
	if r := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": challenge, "passkey": map[string]any{}}); r.status != 400 {
		t.Errorf("empty: %d %s", r.status, r.raw)
	}
	stranger := passkeytest.New(publicURL)
	bad := map[string]any{"ceremony": opt.body["ceremony"], "credential": json.RawMessage(stranger.Get(options))}
	if r := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": challenge, "passkey": bad}); r.status != 401 {
		t.Errorf("stranger: %d %s", r.status, r.raw)
	}
	// The ceremony was used by the failed try; start another one.
	opt = f.post(t, "/t/acme/sign-in/mfa/passkey", "backend", map[string]any{"challenge": challenge})
	options, _ = json.Marshal(opt.body["options"])
	answer = map[string]any{"ceremony": opt.body["ceremony"], "credential": json.RawMessage(a.Get(options))}
	done := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": challenge, "passkey": answer})
	if done.status != 200 || done.body["status"] != "authenticated" || !slices.Equal(amrOf(t, done), []any{"pwd", "hwk", "user", "mfa"}) {
		t.Fatalf("%d %s", done.status, done.raw)
	}
	// The challenge works once.
	if r := f.post(t, "/t/acme/sign-in/mfa/passkey", "backend", map[string]any{"challenge": challenge}); r.status != 400 {
		t.Errorf("reused challenge: %d %s", r.status, r.raw)
	}
	// A user with a challenge but no passkey: options say so.
	f.exec(t, "DELETE FROM passkeys")
	if r := f.post(t, "/t/acme/sign-in/mfa/passkey", "backend", map[string]any{"challenge": "nope"}); r.status != 400 {
		t.Errorf("unknown challenge: %d %s", r.status, r.raw)
	}
}

func TestACloneIsRefusedAndTheCounterIsKept(t *testing.T) {
	f := newFixture(t)
	a := passkeytest.New(publicURL)
	f.withPasskey(t, a)
	for range 2 {
		if res := f.passkeySignIn(t, f.passkeyAnswer(t, a)); res.status != 200 {
			t.Fatalf("%d %s", res.status, res.raw)
		}
	}
	a.Count = 1
	if res := f.passkeySignIn(t, f.passkeyAnswer(t, a)); res.status != 401 {
		t.Errorf("rollback: %d %s", res.status, res.raw)
	}
	if n := f.count(t, "SELECT count(*) FROM passkeys WHERE clone_warning"); n != 1 {
		t.Errorf("%d marked", n)
	}
	var cloned bool
	for _, e := range f.events(t, "acme") {
		if e.Action == "passkey.sign_in" && e.Outcome == "failure" && e.Details["reason"] == "cloned" {
			cloned = true
		}
	}
	if !cloned {
		t.Errorf("not audited: %v", actions(f.events(t, "acme")))
	}
}

func TestPasskeyChallengeEdges(t *testing.T) {
	f := newFixture(t)
	a := passkeytest.New(publicURL)
	f.withPasskey(t, a)
	res := f.backend(t, login("ada", "correct horse battery"))
	challenge := res.body["challenge"]
	// The passkey is removed after the password: no ceremony can start.
	f.exec(t, "DELETE FROM passkeys")
	if r := f.post(t, "/t/acme/sign-in/mfa/passkey", "backend", map[string]any{"challenge": challenge}); r.status != 409 || r.body["error"] != "mfa_not_enrolled" {
		t.Errorf("no passkey: %d %s", r.status, r.raw)
	}
	// A copied passkey does not finish the challenge, and the challenge stays.
	f.withPasskey(t, a)
	for range 2 {
		f.passkeySignIn(t, f.passkeyAnswer(t, a))
	}
	res = f.backend(t, login("ada", "correct horse battery"))
	challenge = res.body["challenge"]
	a.Count = 1
	opt := f.post(t, "/t/acme/sign-in/mfa/passkey", "backend", map[string]any{"challenge": challenge})
	options, _ := json.Marshal(opt.body["options"])
	answer := map[string]any{"ceremony": opt.body["ceremony"], "credential": json.RawMessage(a.Get(options))}
	if r := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": challenge, "passkey": answer}); r.status != 401 {
		t.Errorf("clone: %d %s", r.status, r.raw)
	}
	// Junk in the credential is refused the same way.
	opt = f.post(t, "/t/acme/sign-in/mfa/passkey", "backend", map[string]any{"challenge": challenge})
	junk := map[string]any{"ceremony": opt.body["ceremony"], "credential": json.RawMessage(`{"id":"x"}`)}
	if r := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": challenge, "passkey": junk}); r.status != 401 {
		t.Errorf("junk: %d %s", r.status, r.raw)
	}
	// A suspended user does not get tokens from a passkey.
	f.exec(t, "UPDATE passkeys SET sign_count = 0")
	a.Count = 100
	answer2 := f.passkeyAnswer(t, a)
	f.exec(t, "UPDATE users SET state = 'suspended' WHERE id = '"+f.ada.Subject()+"'")
	if r := f.passkeySignIn(t, answer2); r.status != 401 {
		t.Errorf("suspended: %d %s", r.status, r.raw)
	}
}

func TestPasskeysOffAndDead(t *testing.T) {
	for _, mode := range []string{"off", "dead"} {
		f := newFixtureWith(t, mode)
		opts := f.post(t, "/t/acme/sign-in/passkey/options", "backend", map[string]any{})
		sign := f.post(t, "/t/acme/sign-in/passkey", "backend", map[string]any{"passkey": map[string]any{"ceremony": "x", "credential": json.RawMessage(`{}`)}})
		mfa := f.post(t, "/t/acme/sign-in/mfa/passkey", "backend", map[string]any{"challenge": "x"})
		if mode == "off" {
			for name, r := range map[string]response{"options": opts, "sign-in": sign, "mfa": mfa} {
				if r.status != 404 || r.body["error"] != "not_found" {
					t.Errorf("%s %s: %d %s", mode, name, r.status, r.raw)
				}
			}
			// A password sign-in is as it was: no passkey is offered.
			if res := f.backend(t, login("ada", "correct horse battery")); res.status != 200 || res.body["status"] != "authenticated" {
				t.Errorf("password: %d %s", res.status, res.raw)
			}
			continue
		}
		if opts.status != 500 || strings.Contains(opts.raw, "closed") {
			t.Errorf("%s options: %d %s", mode, opts.status, opts.raw)
		}
		if sign.status != 401 {
			t.Errorf("%s sign-in: %d %s", mode, sign.status, sign.raw)
		}
	}
}

func TestPasskeyCallsAreLimited(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/t/acme/sign-in/passkey/options", "/t/acme/sign-in/passkey"} {
		body := map[string]any{"ip": "203.0.113.9"}
		if strings.HasSuffix(path, "/passkey") {
			body["passkey"] = map[string]any{"ceremony": "x", "credential": json.RawMessage(`{}`)}
		}
		var last response
		for range 130 {
			if last = f.post(t, path, "backend", body); last.status == 429 {
				break
			}
		}
		if last.status != 429 || last.header.Get("Retry-After") == "" || last.body["error"] != "too_many_attempts" {
			t.Errorf("%s: %d %s", path, last.status, last.raw)
		}
	}
	// A wrong ip is refused as everywhere.
	if r := f.post(t, "/t/acme/sign-in/passkey/options", "backend", map[string]any{"ip": "nope"}); r.status != 400 {
		t.Errorf("ip: %d %s", r.status, r.raw)
	}
}
