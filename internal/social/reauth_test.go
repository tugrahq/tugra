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

// Google documents no parameter that asks for the password again, so the
// account chooser stays in every case.
func TestGoogleAlwaysShowsTheAccountChooser(t *testing.T) {
	f := newFixture(t)
	for name, extra := range map[string][]string{
		"plain":           nil,
		"prompt login":    {"prompt", "login"},
		"max_age":         {"max_age", "300"},
		"max_age zero":    {"max_age", "0"},
		"consent + login": {"prompt", "login consent"},
	} {
		t.Run(name, func(t *testing.T) {
			q := startQuery(t, f, "google", extra...)
			if got := q.Get("prompt"); got != "select_account" || q.Has("max_age") {
				t.Errorf("prompt = %q, max_age = %q", got, q.Get("max_age"))
			}
		})
	}
}

// Generic providers and Microsoft are asked with max_age too, so that they
// say when the person signed in.
func TestAFreshSignInIsAskedOfProvidersThatCanSayWhenItWas(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(nil)
	f.configureMicrosoft("common", []string{"example.com"}, true)
	for _, provider := range []string{corpSlug, "microsoft"} {
		for _, extra := range [][]string{{"prompt", "login"}, {"max_age", "300"}} {
			q := startQuery(t, f, provider, extra...)
			if q.Get("prompt") != "login" || q.Get("max_age") != "0" {
				t.Errorf("%s %v: %s", provider, extra, q.Encode())
			}
		}
		if q := startQuery(t, f, provider); q.Has("max_age") {
			t.Errorf("%s plain: max_age sent", provider)
		}
	}
}

func TestReauthenticationOnTheSignInPageButton(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(nil)
	b := f.browser()
	page := b.get(authorizeURL("prompt", "login"))
	id := page.location().Query().Get("request")
	if id == "" {
		t.Fatalf("no request: %s", page.location())
	}
	start := b.get(publicURL + "/t/acme/login/social/" + corpSlug + "?" + url.Values{"request": {id}, "origin": {"page"}}.Encode())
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
