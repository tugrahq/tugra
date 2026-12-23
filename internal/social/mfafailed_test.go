package social_test

import (
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// A wrong second-factor code in the social flow is counted and audited as a
// failed sign-in with the reason mfa_failed. The person is known by then, so the
// event names the user, never the code.
func TestWrongSecondFactorCodeIsAFailedSocialSignIn(t *testing.T) {
	f := newFixture(t)
	ada := known(f)
	f.enrol(t, "person@example.com")
	b := f.browser()
	w := halfway(b, "google")
	step := b.get(w.callback.Header.Get("Location"))
	if bad := b.stepPost(step, func(v url.Values) { v.Set("code", "000000") }); bad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d", bad.StatusCode)
	}
	if got := f.results(); !slices.Contains(got, "google/mfa_failed") {
		t.Errorf("metrics %v", got)
	}
	var found bool
	for _, e := range f.audit(t, "acme", "user.sign_in") {
		if e.Outcome == "failure" && e.Details["reason"] == "mfa_failed" {
			found = true
			if e.Details["via"] != "social" || e.Details["idp"] != "google" || e.Actor.ID != ada.Subject() {
				t.Errorf("event %+v", e)
			}
		}
	}
	if !found {
		t.Error("no user.sign_in failure with the reason mfa_failed")
	}
	if f.ssoCount() != 0 {
		t.Error("a session was started")
	}
}
