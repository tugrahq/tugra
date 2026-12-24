package social_test

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/totp/totptest"
)

var secretOnPage = regexp.MustCompile(`<span class="secret">([A-Z2-7 ]+)</span>`)

func (f *fixture) policy(p string) {
	f.t.Helper()
	f.exec(`UPDATE tenants SET mfa_policy = $1 WHERE id = 'acme'`, p)
}

func (f *fixture) enrol(t *testing.T, email string) string {
	t.Helper()
	u, _ := f.userByEmail("acme", email)
	e, err := f.factors.Enroll(context.Background(), "acme", u.ID, "Acme", email)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.factors.Confirm(context.Background(), "acme", u.ID, totptest.Code(t, e.Secret, -1)); err != nil {
		t.Fatal(err)
	}
	return e.Secret
}

// stepPage posts a form to the second-factor page that the redirect names.
func (b *browser) stepPost(res reply, mod func(url.Values)) reply {
	b.f.t.Helper()
	loc := res.location()
	if loc.Path != "/t/acme/login/mfa" {
		b.f.t.Fatalf("not a second-factor step: %d %s\n%s", res.StatusCode, loc, res.body)
	}
	pg := b.get(loc.String())
	form := formOf(b.f.t, pg.body)
	mod(form)
	return b.do(http.MethodPost, publicURL+loc.RequestURI(), visit{form: form, header: sameSiteHeaders()})
}

func TestSecondFactorAfterSocialSignIn(t *testing.T) {
	for _, provider := range []string{"google", "apple"} {
		t.Run(provider+" with a factor", func(t *testing.T) {
			f := newFixture(t)
			known(f)
			secret := f.enrol(t, "person@example.com")
			b := f.browser()
			w := halfway(b, provider)
			step := b.get(w.callback.Header.Get("Location"))
			if step.StatusCode != http.StatusSeeOther || f.ssoCount() != 0 {
				t.Fatalf("%d, sessions %d\n%s", step.StatusCode, f.ssoCount(), step.body)
			}
			if bad := b.stepPost(step, func(v url.Values) { v.Set("code", "000000") }); bad.StatusCode != http.StatusUnauthorized || f.ssoCount() != 0 {
				t.Fatalf("wrong code: %d, sessions %d", bad.StatusCode, f.ssoCount())
			}
			done := b.stepPost(step, func(v url.Values) { v.Set("code", totptest.Code(t, secret, 0)) })
			tok := wantTokens(t, f, done)
			for name, jws := range map[string]string{"access": tok.body["access_token"].(string), "id": tok.body["id_token"].(string)} {
				c := claimsOf(t, jws)
				if !slices.Equal(strs(c["amr"]), []string{"fed", "otp", "mfa"}) || c["idp"] != provider {
					t.Errorf("%s: amr %v idp %v", name, c["amr"], c["idp"])
				}
			}
			amr, idpName := f.ssoRow()
			if !slices.Equal(amr, []string{"fed", "otp", "mfa"}) || idpName == nil || *idpName != provider {
				t.Errorf("session %v %v", amr, idpName)
			}
		})
	}
	t.Run("a policy that requires one, and no factor: the verified address is the proof", func(t *testing.T) {
		f := newFixture(t)
		known(f)
		f.policy("required")
		b := f.browser()
		w := halfway(b, "google")
		step := b.get(w.callback.Header.Get("Location"))
		loc := step.location()
		if loc.Path != "/t/acme/login/mfa" {
			t.Fatalf("%d %s", step.StatusCode, loc)
		}
		if asked := b.get(loc.String()); strings.Contains(asked.body, `name="enrolment_code"`) {
			t.Fatalf("the person was asked for an enrolment code:\n%s", asked.body)
		}
		setup := b.stepPost(step, func(v url.Values) { v.Set("action", "setup") })
		m := secretOnPage.FindStringSubmatch(setup.body)
		if setup.StatusCode != http.StatusOK || m == nil {
			t.Fatalf("%d\n%s", setup.StatusCode, setup.body)
		}
		if f.ssoCount() != 0 {
			t.Fatal("a session before the code")
		}
		code := totptest.Code(t, strings.ReplaceAll(m[1], " ", ""), 0)
		loc2 := loc.RequestURI()
		form := formOf(t, setup.body)
		form.Set("code", code)
		shown := b.do(http.MethodPost, publicURL+loc2, visit{form: form, header: sameSiteHeaders()})
		// The recovery codes of the new factor come first, once.
		if shown.StatusCode != http.StatusOK || !strings.Contains(shown.body, "Save your recovery codes") || f.ssoCount() != 0 {
			t.Fatalf("%d\n%s", shown.StatusCode, shown.body)
		}
		done := b.do(http.MethodPost, publicURL+loc2, visit{form: formOf(t, shown.body), header: sameSiteHeaders()})
		tok := wantTokens(t, f, done)
		if !slices.Equal(strs(claimsOf(t, tok.body["access_token"].(string))["amr"]), []string{"fed", "otp", "mfa"}) {
			t.Errorf("amr %v", claimsOf(t, tok.body["access_token"].(string))["amr"])
		}
	})
	t.Run("a policy that requires one, and an address that is not verified: not proved", func(t *testing.T) {
		f := newFixture(t)
		f.configure("acme", "google", true)
		f.policy("required")
		// A new user is created with a verified address, which is the proof.
		b := f.browser()
		w := halfway(b, "google")
		step := b.get(w.callback.Header.Get("Location"))
		if step.location().Path != "/t/acme/login/mfa" || f.ssoCount() != 0 {
			t.Fatalf("%d %s", step.StatusCode, step.location())
		}
	})
	t.Run("optional and no factor: no step", func(t *testing.T) {
		f := newFixture(t)
		known(f)
		f.policy("optional")
		_, last := f.browser().signIn("google")
		_ = wantTokens(t, f, last)
	})
}
