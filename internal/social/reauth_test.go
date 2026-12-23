package social_test

import (
	"context"
	"net/url"
	"testing"
	"time"
)

// startQuery runs an authorization request up to the redirect to the provider
// and returns the query of that redirect.
func startQuery(t *testing.T, f *fixture, provider string, extra ...string) url.Values {
	t.Helper()
	b := f.browser()
	auth := b.get(authorizeURL(append([]string{"idp_hint", provider}, extra...)...))
	start := b.get(auth.Header.Get("Location"))
	u, err := url.Parse(start.Header.Get("Location"))
	if err != nil || start.StatusCode != 303 {
		t.Fatalf("start: %d %v", start.StatusCode, err)
	}
	return u.Query()
}

func TestReauthenticationIsPassedToGoogle(t *testing.T) {
	f := newFixture(t)
	for name, tc := range map[string]struct {
		extra  []string
		prompt string
	}{
		"plain":           {nil, "select_account"},
		"prompt login":    {[]string{"prompt", "login"}, "login"},
		"max_age":         {[]string{"max_age", "300"}, "login"},
		"max_age zero":    {[]string{"max_age", "0"}, "login"},
		"consent + login": {[]string{"prompt", "login consent"}, "login"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := startQuery(t, f, "google", tc.extra...).Get("prompt"); got != tc.prompt {
				t.Errorf("prompt = %q, want %q", got, tc.prompt)
			}
		})
	}
}

func TestReauthenticationOnTheSignInPageButton(t *testing.T) {
	f := newFixture(t)
	b := f.browser()
	page := b.get(authorizeURL("prompt", "login"))
	id := page.location().Query().Get("request")
	if id == "" {
		t.Fatalf("no request: %s", page.location())
	}
	start := b.get(publicURL + "/t/acme/login/social/google?" + url.Values{"request": {id}, "origin": {"page"}}.Encode())
	u, _ := url.Parse(start.Header.Get("Location"))
	if got := u.Query().Get("prompt"); got != "login" {
		t.Errorf("prompt = %q, want login", got)
	}
}

// Apple has no parameter that makes a person sign in again, so nothing is sent.
func TestAppleGetsNoReauthenticationParameter(t *testing.T) {
	f := newFixture(t)
	for _, extra := range [][]string{nil, {"prompt", "login"}, {"max_age", "0"}} {
		q := startQuery(t, f, "apple", extra...)
		for _, k := range []string{"prompt", "max_age"} {
			if q.Has(k) {
				t.Errorf("%v: %s sent to Apple: %s", extra, k, q.Get(k))
			}
		}
	}
}

// Decision: auth_time is the time the person came back to Tugra, never an
// earlier time, also when the provider could not be made to ask again.
func TestAuthTimeIsTheTimeOfTheReturn(t *testing.T) {
	for _, provider := range []string{"google", "apple"} {
		t.Run(provider, func(t *testing.T) {
			f := newFixture(t)
			known(f)
			b := f.browser()
			auth := b.get(authorizeURL("idp_hint", provider, "prompt", "login"))
			w := b.throughProvider(b.get(auth.Header.Get("Location")))
			before := time.Now().Add(-time.Second)
			last := b.get(w.callback.Header.Get("Location"))
			_ = wantTokens(t, f, last)
			var at time.Time
			if err := f.pool.QueryRow(context.Background(), `SELECT auth_time FROM sso_sessions ORDER BY created_at DESC LIMIT 1`).Scan(&at); err != nil {
				t.Fatal(err)
			}
			if at.Before(before) || at.After(time.Now().Add(time.Second)) {
				t.Errorf("auth_time %s, flow returned at about %s", at, before)
			}
		})
	}
}
