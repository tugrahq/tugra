package social_test

import (
	"context"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/idp/idptest"
	"github.com/tugrahq/tugra/internal/saml/samltest"
)

// sessionAuthTime is the auth_time of the newest single sign-on session.
func (f *fixture) sessionAuthTime() time.Time {
	f.t.Helper()
	var at time.Time
	if err := f.pool.QueryRow(context.Background(), `SELECT auth_time FROM sso_sessions ORDER BY created_at DESC LIMIT 1`).Scan(&at); err != nil {
		f.t.Fatal(err)
	}
	return at
}

func (f *fixture) refusedAsNotFresh(res reply, label string) {
	f.t.Helper()
	if got := res.location().Query().Get("error"); got != "access_denied" {
		f.t.Errorf("error %q, %d", got, res.StatusCode)
	}
	if got := f.results(); len(got) != 1 || got[0] != label+"/sign_in_not_fresh" {
		f.t.Errorf("metrics %v", got)
	}
	if n := f.count(`SELECT count(*) FROM sso_sessions`); n != 0 {
		f.t.Errorf("%d sessions", n)
	}
}

// claimed changes the auth_time of the ID tokens of the generic provider: nil
// removes the claim.
func (f *fixture) claimed(value any) {
	f.oidc.SetClaims(func(c map[string]any) {
		if value == nil {
			delete(c, "auth_time")
		} else {
			c["auth_time"] = value
		}
	})
}

func TestGenericProviderHasToProveAFreshSignIn(t *testing.T) {
	hourAgo := time.Now().Add(-time.Hour).Unix()
	for name, tc := range map[string]struct {
		extra    []string
		authTime any // of the token
		refused  bool
	}{
		"prompt login, old":          {[]string{"prompt", "login"}, hourAgo, true},
		"prompt login, missing":      {[]string{"prompt", "login"}, nil, true},
		"prompt login, unreadable":   {[]string{"prompt", "login"}, "now", true},
		"prompt login, far future":   {[]string{"prompt", "login"}, time.Now().Add(time.Hour).Unix(), true},
		"prompt login, within skew":  {[]string{"prompt", "login"}, time.Now().Add(-40 * time.Second).Unix(), false},
		"max_age zero, old":          {[]string{"max_age", "0"}, hourAgo, true},
		"max_age, older than asked":  {[]string{"max_age", "300"}, hourAgo, true},
		"max_age, within":            {[]string{"max_age", "7200"}, hourAgo, false},
		"login beats a long max_age": {[]string{"prompt", "login", "max_age", "7200"}, hourAgo, true},
		"nothing asked, old":         {nil, hourAgo, false},
		"nothing asked, missing":     {nil, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.configureOIDC(nil)
			f.person("pat@example.com", true)
			f.claimed(tc.authTime)
			_, last := f.browser().signIn(corpSlug, tc.extra...)
			if tc.refused {
				f.refusedAsNotFresh(last, "oidc")
				return
			}
			_ = wantTokens(t, f, last)
		})
	}
}

// When a fresh sign-in was asked, auth_time is the one of the provider, so it
// is never newer than what was proven.
func TestAuthTimeOfAFreshSignInIsTheOneOfTheProvider(t *testing.T) {
	hourAgo := time.Now().Add(-time.Hour).Truncate(time.Second)
	f := newFixture(t)
	f.configureOIDC(nil)
	f.person("pat@example.com", true)
	f.claimed(hourAgo.Unix())
	_, last := f.browser().signIn(corpSlug, "max_age", "7200")
	claims := claimsOf(t, wantTokens(t, f, last).body["id_token"].(string))
	if claims["auth_time"] != float64(hourAgo.Unix()) || !f.sessionAuthTime().Equal(hourAgo) {
		t.Errorf("auth_time %v, session %s, want %s", claims["auth_time"], f.sessionAuthTime(), hourAgo)
	}
}

func TestMicrosoftHasToProveAFreshSignIn(t *testing.T) {
	f := newFixture(t)
	f.configureMicrosoft("common", []string{"example.com"}, true)
	f.fake.SetUser("microsoft", idptest.User{Subject: "ms-1", Email: "pat@example.com", Name: "Pat", XmsEdov: true})
	_, last := f.browser().signIn("microsoft", "prompt", "login")
	_ = wantTokens(t, f, last)
}

func TestSAMLHasToProveAFreshSignIn(t *testing.T) {
	for name, tc := range map[string]struct {
		extra   []string
		age     time.Duration
		refused bool
	}{
		"prompt login, old":   {[]string{"prompt", "login"}, time.Hour, true},
		"prompt login, new":   {[]string{"prompt", "login"}, 0, false},
		"max_age, within":     {[]string{"max_age", "7200"}, time.Hour, false},
		"max_age, older":      {[]string{"max_age", "300"}, time.Hour, true},
		"nothing asked, old":  {nil, time.Hour, false},
		"nothing asked, new":  {nil, 0, false},
		"max_age zero, fresh": {[]string{"max_age", "0"}, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			i := newIdP(t)
			f.configureSAML(i, nil)
			b := f.browser()
			a := b.startSAML(tc.extra...)
			res := b.respond(i, a, func(o *samltest.Options) { o.AuthnInstant = time.Now().Add(-tc.age) })
			if tc.refused {
				f.refusedAsNotFresh(res, "saml")
				return
			}
			_ = wantTokens(t, f, b.finish(res))
		})
	}
}
