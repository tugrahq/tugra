package social_test

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
)

// wantCode checks that the flow ended with a code for the application and
// returns the tokens.
func wantTokens(t *testing.T, f *fixture, res reply) tokens {
	t.Helper()
	loc := res.location()
	if res.StatusCode != http.StatusFound && res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc.String(), appBack+"?") || loc.Query().Get("state") != "xyz" {
		t.Fatalf("%d %s\n%s", res.StatusCode, loc, res.body)
	}
	tok := f.redeem(t, loc.Query().Get("code"))
	if tok.status != http.StatusOK {
		t.Fatalf("token: %d %v", tok.status, tok.body)
	}
	return tok
}

func wantAppError(t *testing.T, res reply, code string) url.Values {
	t.Helper()
	loc := res.location()
	q := loc.Query()
	if !strings.HasPrefix(loc.String(), appBack+"?") || q.Get("error") != code || q.Get("error_description") == "" || q.Get("state") != "xyz" || q.Get("code") != "" {
		t.Fatalf("%d %s, want error %s\n%s", res.StatusCode, loc, code, res.body)
	}
	return q
}

func wantPage(t *testing.T, res reply, status int) {
	t.Helper()
	if res.StatusCode != status || res.Header.Get("Location") != "" || !strings.Contains(res.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("want a page %d, got %d %q\n%s", status, res.StatusCode, res.Header.Get("Location"), res.body)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", res.Header.Get("Cache-Control"))
	}
}

func TestSignInOfAKnownUserByEmail(t *testing.T) {
	for _, provider := range []string{"google", "apple"} {
		t.Run(provider, func(t *testing.T) {
			f := newFixture(t)
			ada := f.user("acme", directory.Profile{Email: "person@example.com", Name: "Ada"}, "correct horse battery")
			f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
			b := f.browser()
			w, last := b.signIn(provider)
			if w.callback.StatusCode != http.StatusSeeOther || w.callback.Header.Get("Cache-Control") != "no-store" || w.callback.Header.Get("Referrer-Policy") != "no-referrer" {
				t.Fatalf("callback: %d %v", w.callback.StatusCode, w.callback.Header)
			}
			if len(w.callback.Cookies()) != 0 {
				t.Errorf("the callback set a cookie: %v", w.callback.Cookies())
			}
			if w.cb.Method != map[string]string{"google": http.MethodGet, "apple": http.MethodPost}[provider] {
				t.Errorf("the provider answered with %s", w.cb.Method)
			}
			tok := wantTokens(t, f, last)
			for name, jws := range map[string]string{"access": tok.body["access_token"].(string), "id": tok.body["id_token"].(string)} {
				c := claimsOf(t, jws)
				if !slices.Equal(strs(c["amr"]), []string{"fed"}) || c["idp"] != provider {
					t.Errorf("%s token: amr %v idp %v", name, c["amr"], c["idp"])
				}
			}
			amr, idpName := f.ssoRow()
			if !slices.Equal(amr, []string{"fed"}) || idpName == nil || *idpName != provider {
				t.Errorf("session: %v %v", amr, idpName)
			}
			// A refresh repeats both.
			ref := f.tokenCall(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.body["refresh_token"].(string)}})
			if ref.status != http.StatusOK {
				t.Fatalf("refresh %d %v", ref.status, ref.body)
			}
			c := claimsOf(t, ref.body["access_token"].(string))
			if !slices.Equal(strs(c["amr"]), []string{"fed"}) || c["idp"] != provider {
				t.Errorf("refreshed: amr %v idp %v", c["amr"], c["idp"])
			}
			// The same person signs in again by the sub, without a link.
			if n := len(f.audit(t, "acme", "identity.link")); n != 1 {
				t.Errorf("%d identity.link events", n)
			}
			b2 := f.browser()
			_, again := b2.signIn(provider)
			_ = wantTokens(t, f, again)
			if n := len(f.audit(t, "acme", "identity.link")); n != 1 {
				t.Errorf("a known identity linked again: %d events", n)
			}
			if got := f.results(); len(got) != 2 || got[0] != provider+"/success" {
				t.Errorf("metrics %v", got)
			}
		})
	}
}

func TestNewUserOnlyWithAllowSignUp(t *testing.T) {
	f := newFixture(t)
	b := f.browser()
	_, last := b.signIn("google")
	wantAppError(t, last, "access_denied")
	if _, ok := f.userByEmail("acme", "person@example.com"); ok {
		t.Fatal("a user was created with sign-up off")
	}
	f.configure("acme", "google", true)
	_, last = f.browser().signIn("google")
	_ = wantTokens(t, f, last)
	u, ok := f.userByEmail("acme", "person@example.com")
	if !ok || !u.EmailVerified || u.Name != "Pat Person" {
		t.Fatalf("created user %+v", u)
	}
	if n := len(f.audit(t, "acme", "user.create")); n != 1 {
		t.Errorf("%d user.create events", n)
	}
}

func TestAppleNameOnlyForACreatedUser(t *testing.T) {
	f := newFixture(t)
	f.configure("acme", "apple", true)
	_, last := f.browser().signIn("apple")
	_ = wantTokens(t, f, last)
	u, ok := f.userByEmail("acme", "person@example.com")
	if !ok {
		t.Fatal("no user")
	}
	// The fake sends the name of the person in the form at the first sign-in.
	if u.Name != "Apple Person" {
		t.Errorf("name %q", u.Name)
	}
}

func TestAppleNameIsNotUsedForAnExistingUser(t *testing.T) {
	f := newFixture(t)
	ada := f.user("acme", directory.Profile{Email: "person@example.com", Name: "Ada Lovelace"}, "correct horse battery")
	f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
	_, last := f.browser().signIn("apple")
	_ = wantTokens(t, f, last)
	if u, _ := f.userByEmail("acme", "person@example.com"); u.Name != "Ada Lovelace" {
		t.Errorf("the name of an existing user changed to %q", u.Name)
	}
}
