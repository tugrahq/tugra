package signin_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/passkey/passkeytest"
)

const (
	firefoxAgent = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
	safariAgent  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"
)

func (f fixture) suspicion(t *testing.T, mode string) {
	t.Helper()
	f.exec(t, fmt.Sprintf("UPDATE tenants SET suspicious_sign_in = '%s' WHERE id = 'acme'", mode))
}

// from is a sign-in of ada as an end user at ip with agent.
func (f fixture) from(t *testing.T, ip, agent string) response {
	t.Helper()
	return f.backend(t, fmt.Sprintf(`{"login":"ada","password":"correct horse battery","ip":%q,"user_agent":%q}`, ip, agent))
}

func (f fixture) unusualEvents(t *testing.T) int {
	t.Helper()
	n := 0
	for _, e := range f.events(t, "acme") {
		if e.Action == "signin.unusual" {
			n++
		}
	}
	return n
}

func (f fixture) contextCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(bg, "SELECT count(*) FROM sign_in_contexts").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPasswordSignInFromAnUnseenContextIsNoticed(t *testing.T) {
	f := newFixture(t)
	f.suspicion(t, "notify")
	if res := f.from(t, "203.0.113.5", firefoxAgent); res.status != 200 {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if f.unusualEvents(t) != 0 || len(f.inbox.Messages(t)) != 0 {
		t.Fatal("the first sign-in is unusual")
	}
	// The same /24 and browser family: not unusual.
	if res := f.from(t, "203.0.113.99", firefoxAgent); res.status != 200 || f.unusualEvents(t) != 0 {
		t.Fatalf("%d %s, events %d", res.status, res.raw, f.unusualEvents(t))
	}
	// A new network and browser: the sign-in works, the user is told.
	if res := f.from(t, "198.51.100.8", safariAgent); res.status != 200 || res.body["access_token"] == nil {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if f.unusualEvents(t) != 1 {
		t.Fatalf("events %d", f.unusualEvents(t))
	}
	messages := f.inbox.Messages(t)
	if len(messages) != 1 || messages[0].To != "ada@acme.com" {
		t.Fatalf("%+v", messages)
	}
	data := messages[0].Data
	for _, want := range []string{"Safari on macOS", "198.51.100.0/24"} {
		if !strings.Contains(data, want) {
			t.Errorf("the notice does not say %q:\n%s", want, data)
		}
	}
	for _, bad := range []string{"198.51.100.8", "http://", "https://"} {
		if strings.Contains(data, bad) {
			t.Errorf("the notice holds %q", bad)
		}
	}
	// A repeat from the same new context is known now: no second notice.
	f.from(t, "198.51.100.77", safariAgent)
	if f.unusualEvents(t) != 1 || len(f.inbox.Messages(t)) != 1 {
		t.Errorf("events %d, messages %d", f.unusualEvents(t), len(f.inbox.Messages(t)))
	}
}

func TestSuspicionOffByDefaultStoresNothing(t *testing.T) {
	f := newFixture(t)
	f.from(t, "203.0.113.5", firefoxAgent)
	f.from(t, "198.51.100.8", safariAgent)
	if f.contextCount(t) != 0 || f.unusualEvents(t) != 0 {
		t.Errorf("contexts %d, events %d", f.contextCount(t), f.unusualEvents(t))
	}
}

// The backend that calls is not the end user: without the address and the
// browser of the end user there is nothing to compare, and the address of the
// backend is never used.
func TestTheAddressOfTheBackendIsNotTheEndUser(t *testing.T) {
	f := newFixture(t)
	f.suspicion(t, "notify")
	for range 3 {
		if res := f.backend(t, login("ada", "correct horse battery")); res.status != 200 {
			t.Fatalf("%d %s", res.status, res.raw)
		}
	}
	if f.contextCount(t) != 0 || f.unusualEvents(t) != 0 {
		t.Errorf("contexts %d, events %d", f.contextCount(t), f.unusualEvents(t))
	}
}

// A context is remembered when the sign-in is complete, so a password that
// somebody typed from elsewhere, without the second factor, leaves no trace and
// makes nothing familiar.
func TestContextIsRememberedAfterTheSecondFactor(t *testing.T) {
	f := newFixture(t)
	secret, _ := f.withFactor(t)
	f.suspicion(t, "notify")
	body := func(extra map[string]any) map[string]any {
		return ada(extra)
	}
	signIn := func(ip, agent string) response {
		return f.post(t, "/t/acme/sign-in", "backend", body(map[string]any{"ip": ip, "user_agent": agent}))
	}
	finish := func(res response, ip, agent string) response {
		t.Helper()
		if res.body["status"] != "mfa_required" {
			t.Fatalf("%d %s", res.status, res.raw)
		}
		return f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": res.body["challenge"], "code": f.code(t, secret), "ip": ip, "user_agent": agent})
	}
	if res := finish(signIn("203.0.113.5", firefoxAgent), "203.0.113.5", firefoxAgent); res.status != 200 {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if f.contextCount(t) != 1 {
		t.Fatalf("contexts %d", f.contextCount(t))
	}
	// The password from somewhere else, and no code.
	signIn("198.51.100.8", safariAgent)
	if f.contextCount(t) != 1 || f.unusualEvents(t) != 0 {
		t.Fatalf("a password alone left contexts %d, events %d", f.contextCount(t), f.unusualEvents(t))
	}
	// With the code it is a sign-in, and an unusual one.
	if res := finish(signIn("198.51.100.8", safariAgent), "198.51.100.8", safariAgent); res.status != 200 {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if f.contextCount(t) != 2 || f.unusualEvents(t) != 1 {
		t.Errorf("contexts %d, events %d", f.contextCount(t), f.unusualEvents(t))
	}
}

func TestNativeSocialSignInIsWatchedToo(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	f.suspicion(t, "notify")
	in := func(ip, agent string) {
		t.Helper()
		res := f.signInNative(t, native{provider: "google", body: map[string]any{"ip": ip, "user_agent": agent}})
		if res.status != 200 || res.body["access_token"] == nil {
			t.Fatalf("%d %s", res.status, res.raw)
		}
	}
	in("203.0.113.5", firefoxAgent)
	in("198.51.100.8", firefoxAgent)
	if f.unusualEvents(t) != 1 {
		t.Errorf("events %d", f.unusualEvents(t))
	}
}

func TestPasskeySignInIsWatchedToo(t *testing.T) {
	f := newFixture(t)
	a := passkeytest.New(publicURL)
	f.withPasskey(t, a)
	f.suspicion(t, "notify")
	in := func(ip string) {
		t.Helper()
		res := f.post(t, "/t/acme/sign-in/passkey", "backend", map[string]any{"passkey": f.passkeyAnswer(t, a), "ip": ip, "user_agent": firefoxAgent})
		if res.status != http.StatusOK || res.body["access_token"] == nil {
			t.Fatalf("%d %s", res.status, res.raw)
		}
	}
	in("203.0.113.5")
	in("198.51.100.8")
	if f.unusualEvents(t) != 1 {
		t.Errorf("events %d", f.unusualEvents(t))
	}
}

func TestStepUpDoesNotChangeTheDirectAPI(t *testing.T) {
	// A user who has a factor always gives it at the password step, so step_up
	// adds nothing here: the sign-in is only noticed.
	f := newFixture(t)
	secret, _ := f.withFactor(t)
	f.suspicion(t, "step_up")
	first := f.post(t, "/t/acme/sign-in", "backend", ada(map[string]any{"ip": "203.0.113.5", "user_agent": firefoxAgent}))
	if first.body["status"] != "mfa_required" {
		t.Fatalf("%d %s", first.status, first.raw)
	}
	if done := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": first.body["challenge"], "code": f.code(t, secret), "ip": "203.0.113.5", "user_agent": firefoxAgent}); done.status != 200 {
		t.Fatalf("%d %s", done.status, done.raw)
	}
	if !slices.Contains(actions(f.events(t, "acme")), "user.sign_in/success") {
		t.Error("no sign-in")
	}
}
