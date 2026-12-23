package social_test

import (
	"net/http"
	"strings"
	"testing"
)

func TestIDPHint(t *testing.T) {
	startOf := func(t *testing.T, res reply, provider string) {
		t.Helper()
		loc := res.location()
		if res.StatusCode != http.StatusFound || loc.Path != "/t/acme/login/social/"+provider || loc.Query().Get("origin") != "app" || loc.Query().Get("request") == "" {
			t.Fatalf("%d %s\n%s", res.StatusCode, loc, res.body)
		}
	}
	t.Run("both providers start the flow", func(t *testing.T) {
		f := newFixture(t)
		for _, p := range []string{"google", "apple"} {
			startOf(t, f.browser().get(authorizeURL("idp_hint", p)), p)
		}
	})
	t.Run("a request without a hint goes to the page", func(t *testing.T) {
		f := newFixture(t)
		if loc := f.browser().get(authorizeURL()).location(); loc.Path != "/t/acme/login" {
			t.Errorf("%s", loc)
		}
	})
	t.Run("the hint beats the login URL of the client", func(t *testing.T) {
		f := newFixture(t)
		res := f.browser().get(authorizeURL("client_id", "custom", "idp_hint", "google"))
		startOf(t, res, "google")
		without := f.browser().get(authorizeURL("client_id", "custom"))
		if !strings.HasPrefix(without.location().String(), "https://login.example.com/start") {
			t.Fatalf("login URL: %s", without.location())
		}
	})
	t.Run("values that are refused", func(t *testing.T) {
		f := newFixture(t)
		for name, q := range map[string]string{
			"unknown":   "github",
			"upper":     "Google",
			"two words": "google apple",
			"a path":    "google/../apple",
		} {
			res := f.browser().get(authorizeURL("idp_hint", q))
			loc := res.location()
			if !strings.HasPrefix(loc.String(), appBack+"?") || loc.Query().Get("error") != "invalid_request" || loc.Query().Get("state") != "xyz" {
				t.Errorf("%s: %d %s", name, res.StatusCode, loc)
			}
		}
		repeated := f.browser().get(strings.Replace(authorizeURL("idp_hint", "google"), "idp_hint=google", "idp_hint=google&idp_hint=apple", 1))
		if repeated.location().Query().Get("error") != "invalid_request" {
			t.Errorf("repeated: %s", repeated.location())
		}
	})
	t.Run("a provider that is off or not set up", func(t *testing.T) {
		f := newFixture(t)
		f.setEnabled("acme", "apple", false)
		res := f.browser().get(authorizeURL("idp_hint", "apple"))
		if q := res.location().Query(); q.Get("error") != "invalid_request" || !strings.HasPrefix(res.location().String(), appBack) {
			t.Errorf("off: %s", res.location())
		}
		// Another tenant has none of them.
		other := f.browser().get(strings.Replace(authorizeURL("idp_hint", "google"), "/t/acme/", "/t/globex/", 1))
		if other.location().Query().Get("error") != "invalid_request" {
			t.Errorf("globex: %s", other.location())
		}
	})
	t.Run("prompt none never leaves the application", func(t *testing.T) {
		f := newFixture(t)
		res := f.browser().get(authorizeURL("idp_hint", "google", "prompt", "none"))
		if res.location().Query().Get("error") != "login_required" || !strings.HasPrefix(res.location().String(), appBack) {
			t.Errorf("%s", res.location())
		}
	})
	t.Run("a session that is usable is used, whatever the hint", func(t *testing.T) {
		f := newFixture(t)
		known(f)
		b := f.browser()
		_, last := b.signIn("google")
		_ = wantTokens(t, f, last)
		res := b.get(authorizeURL("idp_hint", "apple"))
		if res.location().Query().Get("code") == "" || f.ssoCount() != 1 {
			t.Errorf("%s, sessions %d", res.location(), f.ssoCount())
		}
		// prompt=login makes a new sign-in at the hinted provider.
		again := b.get(authorizeURL("idp_hint", "apple", "prompt", "login"))
		if again.location().Path != "/t/acme/login/social/apple" {
			t.Errorf("prompt=login: %s", again.location())
		}
	})
}
