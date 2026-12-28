package panelauth_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/passkey/passkeytest"
	"github.com/tugrahq/tugra/internal/totp"
)

// withPasskey registers a passkey of the user of the realm.
func (f fixture) withPasskey(t *testing.T, realm, login string) *passkeytest.Authenticator {
	t.Helper()
	a := passkeytest.New(publicURL)
	options, token, err := f.passkeys.Begin(ctx, realm, f.users[login].ID, login, login)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.passkeys.Finish(ctx, realm, f.users[login].ID, token, "Key", a.Create(options)); err != nil {
		t.Fatal(err)
	}
	return a
}

// answer runs the ceremony of a challenge with a.
func (f fixture) answer(t *testing.T, realm string, challenge any, a *passkeytest.Authenticator) reply {
	t.Helper()
	start := f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa/passkey", body: map[string]any{"realm": realm, "challenge": challenge}})
	if start.status != 200 {
		t.Fatalf("options: %d %s", start.status, start.raw)
	}
	options, err := json.Marshal(start.body["options"])
	if err != nil {
		t.Fatal(err)
	}
	return f.do(t, call{method: "POST", path: "/api/v1/panel/sign-in/mfa", body: map[string]any{"realm": realm, "challenge": challenge,
		"passkey": map[string]any{"ceremony": start.body["ceremony"], "credential": json.RawMessage(a.Get(options))}}})
}

func TestPasskeyIsTheSecondFactorOfThePanel(t *testing.T) {
	// The system realm and a tenant follow the same rules.
	for realm, login := range map[string]string{"": "root", "acme": "ann"} {
		t.Run(login, func(t *testing.T) {
			f := newFixture(t)
			stored := realm
			if stored == "" {
				stored = directory.SystemTenant
			}
			f.policy(t, stored, "required")
			a := f.withPasskey(t, stored, login)
			email := login + "@" + stored + ".example"
			res := f.signIn(t, realm, email, password)
			if res.body["status"] != "mfa_required" || res.body["passkey"] != true || res.body["code"] != nil || hasCookie(f, res) {
				t.Fatalf("sign-in: %d %s", res.status, res.raw)
			}
			challenge := res.body["challenge"]
			// Neither a code nor a new authenticator app stands for the passkey.
			for _, path := range []string{"sign-in/mfa", "sign-in/mfa/enroll", "sign-in/mfa/confirm"} {
				got := f.do(t, call{method: "POST", path: "/api/v1/panel/" + path, body: map[string]any{"realm": realm, "challenge": challenge, "code": "123456"}})
				if got.status == 200 || hasCookie(f, got) {
					t.Errorf("%s: %d %s", path, got.status, got.raw)
				}
			}
			// A passkey that the user does not have is refused; the challenge stays.
			if got := f.answer(t, realm, challenge, passkeytest.New(publicURL)); got.status != 401 || got.body["error"] != "invalid_passkey" || hasCookie(f, got) {
				t.Errorf("a stranger's passkey: %d %s", got.status, got.raw)
			}
			done := f.answer(t, realm, challenge, a)
			if done.status != 200 || done.body["status"] != "authenticated" || !hasCookie(f, done) {
				t.Fatalf("with the passkey: %d %s", done.status, done.raw)
			}
			var amr []string
			if err := f.pool.QueryRow(ctx, "SELECT amr FROM panel_sessions WHERE ended_at IS NULL").Scan(&amr); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(amr, []string{"pwd", "hwk", "user", "mfa"}) {
				t.Errorf("amr %v", amr)
			}
			if got := f.last(t, stored, "passkey.sign_in"); got.Outcome != audit.Success || got.Details["via"] != "panel" {
				t.Errorf("audit: %+v", got)
			}
			if f.count(t, stored, "passkey.sign_in", audit.Failure) != 1 {
				t.Error("the refusal is not audited")
			}

			// A reset removes the passkey, and ends the sessions, also with no app.
			if err := f.factors.Reset(ctx, stored, f.users[login].ID); err != nil {
				t.Fatal(err)
			}
			if n, err := f.passkeys.Count(ctx, stored, f.users[login].ID); err != nil || n != 0 {
				t.Errorf("%d passkeys, %v", n, err)
			}
			if err := f.factors.Reset(ctx, stored, f.users[login].ID); !errors.Is(err, totp.ErrNoFactor) {
				t.Errorf("a second reset: %v", err)
			}
			if res := f.signIn(t, realm, email, password); res.body["status"] != "mfa_enrollment_required" {
				t.Errorf("after the reset: %s", res.raw)
			}
		})
	}
}

func TestPanelPasskeyNeedsAWholeAnswerAndARealChallenge(t *testing.T) {
	f := newFixture(t)
	// ann has an app and a passkey: the panel offers both.
	f.enrol(t, "acme", "ann@acme.example")
	f.withPasskey(t, "acme", "ann")
	res := f.signIn(t, "acme", "ann@acme.example", password)
	if res.body["passkey"] != true || res.body["code"] != true {
		t.Fatalf("both factors: %s", res.raw)
	}
	for name, c := range map[string]struct {
		path  string
		body  map[string]any
		error string
	}{
		"no challenge": {"sign-in/mfa/passkey", map[string]any{"realm": "acme", "challenge": "x"}, "invalid_challenge"},
		"no ceremony":  {"sign-in/mfa", map[string]any{"realm": "acme", "challenge": res.body["challenge"], "passkey": map[string]any{}}, "invalid_request"},
		"old ceremony": {"sign-in/mfa", map[string]any{"realm": "acme", "challenge": res.body["challenge"], "passkey": map[string]any{"ceremony": "x", "credential": map[string]any{}}}, "invalid_passkey"},
	} {
		got := f.do(t, call{method: "POST", path: "/api/v1/panel/" + c.path, body: c.body})
		if got.body["error"] != c.error || hasCookie(f, got) {
			t.Errorf("%s: %d %s", name, got.status, got.raw)
		}
	}
}
