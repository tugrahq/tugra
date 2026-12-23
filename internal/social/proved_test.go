package social_test

import (
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/idp/idptest"
)

// A person whose tenant requires a second factor and who has none sets one up
// with the code that was mailed to their address, unless the provider vouched
// for that very address. These tests hold that line: the address that the
// provider gives now must be the address of the user, and verified.
func TestEnrolmentCodeIsSkippedOnlyForTheProvedAddress(t *testing.T) {
	for _, tc := range []struct {
		name      string
		user      idptest.User
		wantAsked bool
	}{
		{"same verified address", idptest.User{Subject: "google-sub-1", Email: "person@example.com", EmailVerified: true}, false},
		{"same address, normalised the same way", idptest.User{Subject: "google-sub-1", Email: "Person@Example.COM", EmailVerified: true}, false},
		{"another address", idptest.User{Subject: "google-sub-1", Email: "other@example.com", EmailVerified: true}, true},
		{"the address is not verified", idptest.User{Subject: "google-sub-1", Email: "person@example.com", EmailVerified: false}, true},
		{"another address that is not verified", idptest.User{Subject: "google-sub-1", Email: "other@example.com", EmailVerified: false}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			known(f)
			// The first sign-in links the identity while no factor is needed.
			_, last := f.browser().signIn("google")
			_ = wantTokens(t, f, last)
			f.policy("required")
			f.fake.SetUser("google", tc.user)
			b := f.browser()
			w := halfway(b, "google")
			step := b.get(w.callback.Header.Get("Location"))
			loc := step.location()
			if loc.Path != "/t/acme/login/mfa" {
				t.Fatalf("%d %s\n%s", step.StatusCode, loc, step.body)
			}
			asked := strings.Contains(b.get(loc.String()).body, `name="enrolment_code"`)
			if asked != tc.wantAsked {
				t.Errorf("asked for an enrolment code = %v, want %v", asked, tc.wantAsked)
			}
			if f.ssoCount() != 1 {
				t.Errorf("sessions %d: only the first sign-in may have one", f.ssoCount())
			}
		})
	}
}
