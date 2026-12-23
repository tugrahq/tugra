package social_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/idp/idptest"
)

func TestNothingOfTheProviderLeaks(t *testing.T) {
	f := newFixture(t)
	known(f)
	f.configure("acme", "google", true)
	var seen []string
	collect := func(r reply) {
		seen = append(seen, r.body, r.Header.Get("Location"))
		seen = append(seen, headerValues(r.Header)...)
	}

	secrets := []string{
		"person@example.com", "google-sub-1", "apple-sub-1", idptest.GoogleClientSecret, string(f.fake.ApplePrivateKeyPEM()),
	}
	// A good sign-in, a refused one, one with each class of failure.
	for _, provider := range []string{"google", "apple"} {
		w, last := f.browser().signIn(provider)
		collect(w.start)
		collect(w.callback)
		collect(last)
	}
	for _, d := range []idptest.Defect{idptest.WrongAudience, idptest.Token500, idptest.TokenInvalidClient, idptest.NoEmail} {
		f.fake.Set(d)
		w, last := f.browser().signIn("google")
		collect(w.callback)
		collect(last)
		f.fake.Clear()
	}
	b := f.browser()
	pageURL, start := b.pageStart("google")
	_ = pageURL
	f.fake.Set(idptest.WrongAudience)
	w := b.throughProvider(b.get(start))
	collect(w.callback)
	collect(b.get(w.callback.Header.Get("Location")))
	f.fake.Clear()

	joined := strings.Join(seen, "\n")
	for _, secret := range secrets {
		if strings.Contains(joined, secret) {
			t.Errorf("%q is in a page, header or redirect", secret)
		}
	}
	logs := f.logs.String()
	for _, secret := range append(secrets, appVerify, "n-0S6_WzA2Mj") {
		if strings.Contains(logs, secret) {
			t.Errorf("%q is in the log", secret)
		}
	}
	events, err := audit.List(context.Background(), f.pool, "acme", 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(events)
	for _, secret := range secrets {
		if strings.Contains(string(raw), secret) {
			t.Errorf("%q is in an audit event", secret)
		}
	}
	for _, e := range events {
		if e.Action == "user.sign_in" && e.Outcome == audit.Failure {
			if e.Details["idp"] == nil || e.Details["reason"] == nil {
				t.Errorf("failed sign-in without idp and reason: %+v", e)
			}
		}
	}
	if len(f.audit(t, "acme", "user.sign_in")) == 0 {
		t.Error("no sign-in event")
	}
}

func headerValues(h http.Header) []string {
	var out []string
	for k, v := range h {
		if k == "Set-Cookie" {
			continue
		}
		out = append(out, v...)
	}
	return out
}

func TestRateLimits(t *testing.T) {
	f := newFixture(t)
	b := f.browser()
	check := func(name, target string, method string, form url.Values, floor int) {
		t.Helper()
		var last reply
		for i := 0; i < 130; i++ {
			last = b.do(method, target, visit{form: form, crossSite: form != nil})
			if last.StatusCode == http.StatusTooManyRequests {
				if last.Header.Get("Retry-After") == "" || last.Header.Get("Location") != "" || last.Header.Get("Cache-Control") != "no-store" {
					t.Errorf("%s: 429 without Retry-After or no-store: %v", name, last.Header)
				}
				if i < floor {
					t.Errorf("%s: limited after only %d", name, i)
				}
				return
			}
		}
		t.Errorf("%s: never limited, last %d", name, last.StatusCode)
	}
	check("start", publicURL+"/t/acme/login/social/google?origin=app&request=nope", http.MethodGet, nil, 115)
	check("callback", publicURL+"/t/acme/login/social/google/callback?state=nope", http.MethodGet, nil, 115)
	check("apple callback", publicURL+"/t/acme/login/social/apple/callback", http.MethodPost, url.Values{"state": {"nope"}}, 0) // the bucket of the callbacks is shared
	check("continue", publicURL+"/t/acme/login/social/continue?ticket=nope", http.MethodGet, nil, 115)
	if got := f.results(); !containsAll(got, "google/rate_limited") {
		t.Errorf("metrics %v", got[:min(len(got), 3)])
	}
}

func containsAll(list []string, want ...string) bool {
	for _, w := range want {
		found := false
		for _, l := range list {
			found = found || l == w
		}
		if !found {
			return false
		}
	}
	return true
}
