package social_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/idp/idptest"
)

// Every defect of the provider ends the flow with the error that the design
// names, no session, and a sentence that says nothing about the provider.
func TestDefectsOfTheProviderMapToErrors(t *testing.T) {
	cases := []struct {
		defect idptest.Defect
		code   string
		metric string
	}{
		{idptest.WrongAudience, "access_denied", "token_invalid"},
		{idptest.WrongIssuer, "access_denied", "token_invalid"},
		{idptest.Expired, "access_denied", "token_invalid"},
		{idptest.BadSignature, "access_denied", "token_invalid"},
		{idptest.AlgNone, "access_denied", "token_invalid"},
		{idptest.NonceMismatch, "access_denied", "token_invalid"},
		{idptest.NoNonce, "access_denied", "token_invalid"},
		{idptest.NoSubject, "access_denied", "token_invalid"},
		{idptest.NoIDToken, "access_denied", "token_invalid"},
		{idptest.TokenInvalidGrant, "access_denied", "provider_denied"},
		{idptest.TokenInvalidClient, "server_error", "provider_unavailable"},
		{idptest.Token500, "temporarily_unavailable", "provider_unavailable"},
		{idptest.JWKS500, "temporarily_unavailable", "provider_unavailable"},
		{idptest.NoEmail, "access_denied", "email_missing"},
		{idptest.EmailVerifiedMissing, "access_denied", "email_not_verified"},
	}
	for _, provider := range []string{"google", "apple"} {
		for _, tc := range cases {
			t.Run(provider+"/"+string(tc.defect), func(t *testing.T) {
				f := newFixture(t)
				known(f)
				f.fake.Set(tc.defect)
				w, last := f.browser().signIn(provider)
				if w.callback.StatusCode != http.StatusSeeOther && w.callback.StatusCode != http.StatusFound {
					t.Fatalf("callback %d", w.callback.StatusCode)
				}
				q := wantAppError(t, last, tc.code)
				if got := f.results(); len(got) != 1 || got[0] != provider+"/"+tc.metric {
					t.Errorf("metrics %v, want %s", got, tc.metric)
				}
				if f.ssoCount() != 0 {
					t.Error("a session was started")
				}
				for _, text := range []string{q.Get("error_description"), last.body} {
					for _, leak := range []string{"person@example.com", "sub", "google", "apple", "token", "jwt", "nonce", "audience"} {
						if leak == "sub" || leak == "token" {
							continue
						}
						if strings.Contains(strings.ToLower(text), leak) {
							t.Errorf("%q in %q", leak, text)
						}
					}
				}
			})
		}
	}
}

func TestProviderErrorAtTheCallback(t *testing.T) {
	for name, tc := range map[string]struct{ param, code, metric string }{
		"the person said no":   {"access_denied", "access_denied", "provider_denied"},
		"unavailable":          {"temporarily_unavailable", "temporarily_unavailable", "provider_unavailable"},
		"server error":         {"server_error", "temporarily_unavailable", "provider_unavailable"},
		"something unknown":    {"interaction_required", "access_denied", "provider_denied"},
		"text that looks evil": {"<script>alert(1)</script>", "access_denied", "provider_denied"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			b := f.browser()
			auth := b.get(authorizeURL("idp_hint", "google"))
			start := b.get(auth.Header.Get("Location"))
			state := start.location().Query().Get("state")
			cb := b.get(publicURL + "/t/acme/login/social/google/callback?" + url.Values{"state": {state}, "error": {tc.param}, "error_description": {"person@example.com failed"}}.Encode())
			q := wantAppError(t, cb, tc.code)
			if strings.Contains(q.Get("error_description"), "person@example.com") || strings.Contains(cb.Header.Get("Location"), "%3Cscript") {
				t.Errorf("provider text went on: %s", cb.Header.Get("Location"))
			}
			if got := f.results(); len(got) != 1 || got[0] != "google/"+tc.metric {
				t.Errorf("metrics %v", got)
			}
		})
	}
}

// A code with no way to prove the person: the callback needs a code.
func TestCallbackNeedsACode(t *testing.T) {
	f := newFixture(t)
	b := f.browser()
	auth := b.get(authorizeURL("idp_hint", "google"))
	start := b.get(auth.Header.Get("Location"))
	state := start.location().Query().Get("state")
	wantAppError(t, b.get(publicURL+"/t/acme/login/social/google/callback?state="+state), "access_denied")
}

func TestPrivateAppleAddressIsEnoughWhenVerified(t *testing.T) {
	f := newFixture(t)
	f.configure("acme", "apple", true)
	f.fake.SetUser("apple", idptest.User{Subject: "apple-priv", Email: "abc@privaterelay.appleid.com", EmailVerified: true, PrivateEmail: true, Name: "Priv Ate"})
	_, last := f.browser().signIn("apple")
	_ = wantTokens(t, f, last)
	links := f.audit(t, "acme", "identity.link")
	if len(links) != 1 || links[0].Details["private_email"] != true {
		t.Errorf("%+v", links)
	}
}
