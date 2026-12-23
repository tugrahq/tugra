package social_test

import (
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/idp/idptest"
)

func bindingCookies(b *browser) (names []string) {
	for name := range b.jar {
		if strings.Contains(name, "login_social-") {
			names = append(names, name)
		}
	}
	return names
}

// The binding cookie of a flow is of no use once the flow has ended, whether it
// worked or not.
func TestBindingCookieIsClearedWhenTheFlowFails(t *testing.T) {
	t.Run("a token that is refused", func(t *testing.T) {
		f := newFixture(t)
		known(f)
		f.fake.Set(idptest.WrongAudience)
		b := f.browser()
		halfway(b, "google")

		if left := bindingCookies(b); len(left) != 0 {
			t.Errorf("cookies left: %v", left)
		}
	})
	t.Run("a code that the provider refuses", func(t *testing.T) {
		f := newFixture(t)
		known(f)
		f.fake.Set(idptest.TokenInvalidGrant)
		b := f.browser()
		halfway(b, "google")
		if left := bindingCookies(b); len(left) != 0 {
			t.Errorf("cookies left: %v", left)
		}
	})
	t.Run("a sign-in that works leaves none", func(t *testing.T) {
		f := newFixture(t)
		known(f)
		b := f.browser()
		_, last := b.signIn("google")
		_ = wantTokens(t, f, last)
		if left := bindingCookies(b); len(left) != 0 {
			t.Errorf("cookies left: %v", left)
		}
	})
}
