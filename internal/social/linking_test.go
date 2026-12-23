package social_test

import (
	"context"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idp/idptest"
)

func TestLinkingRules(t *testing.T) {
	t.Run("an unverified email at the provider links nothing", func(t *testing.T) {
		f := newFixture(t)
		ada := f.user("acme", directory.Profile{Email: "person@example.com"}, "correct horse battery")
		f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
		f.fake.SetUser("google", idptest.User{Subject: "g-1", Email: "person@example.com", EmailVerified: false})
		_, last := f.browser().signIn("google")
		wantAppError(t, last, "access_denied")
		if n := len(f.audit(t, "acme", "identity.link")); n != 0 {
			t.Errorf("%d identity.link events", n)
		}
		if f.ssoCount() != 0 {
			t.Error("a session was started")
		}
	})
	t.Run("no email", func(t *testing.T) {
		f := newFixture(t)
		f.fake.Set(idptest.NoEmail)
		_, last := f.browser().signIn("google")
		wantAppError(t, last, "access_denied")
		if got := f.results(); len(got) != 1 || got[0] != "google/email_missing" {
			t.Errorf("metrics %v", got)
		}
	})
	t.Run("a known sub signs in whatever the email is now", func(t *testing.T) {
		f := newFixture(t)
		ada := f.user("acme", directory.Profile{Email: "person@example.com"}, "correct horse battery")
		f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
		_, last := f.browser().signIn("google")
		_ = wantTokens(t, f, last)
		f.fake.SetUser("google", idptest.User{Subject: "google-sub-1", Email: "other@example.com", EmailVerified: false})
		_, last = f.browser().signIn("google")
		tok := wantTokens(t, f, last)
		if claimsOf(t, tok.body["access_token"].(string))["email"] != "person@example.com" {
			t.Errorf("another user signed in: %v", claimsOf(t, tok.body["access_token"].(string)))
		}
	})
	t.Run("an unverified local account is cleaned and the user is told", func(t *testing.T) {
		f := newFixture(t)
		// The attacker registered the address with a password that they know.
		f.user("acme", directory.Profile{Email: "person@example.com"}, "attacker password 1")
		if _, err := f.pool.Exec(context.Background(), `INSERT INTO sessions (tenant_id, user_id, client_id, scopes, amr) SELECT 'acme', id, 'web', '{openid}', '{pwd}' FROM users WHERE email = 'person@example.com'`); err != nil {
			t.Fatal(err)
		}
		_, last := f.browser().signIn("google")
		_ = wantTokens(t, f, last)
		var hash *string
		var open int
		_ = f.pool.QueryRow(context.Background(), `SELECT password_hash FROM users WHERE email = 'person@example.com'`).Scan(&hash)
		_ = f.pool.QueryRow(context.Background(), `SELECT count(*) FROM sessions WHERE ended_at IS NULL AND amr = '{pwd}'`).Scan(&open)
		if hash != nil || open != 0 {
			t.Errorf("password kept: %v, attacker sessions open: %d", hash != nil, open)
		}
		links := f.audit(t, "acme", "identity.link")
		if len(links) != 1 || links[0].Details["email_verified_before"] != false || links[0].Details["password_cleared"] != true || links[0].Details["sessions_ended"] != true {
			t.Fatalf("link events %+v", links)
		}
		if ends := f.audit(t, "acme", "session.end"); len(ends) != 1 {
			t.Errorf("%d session.end events", len(ends))
		}
		found := false
		for _, m := range f.inbox.Messages(t) {
			if strings.Contains(m.Data, "sessions were ended") {
				found = true
			}
		}
		if !found {
			t.Error("the user did not get the notice that the sessions were ended")
		}
	})
	t.Run("an invited user becomes active", func(t *testing.T) {
		f := newFixture(t)
		invited, err := directory.CreateInvitedUser(context.Background(), f.pool, "acme", directory.Profile{Email: "person@example.com"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, last := f.browser().signIn("google")
		_ = wantTokens(t, f, last)
		u, _ := f.userByEmail("acme", "person@example.com")
		if u.ID != invited.ID || u.State != "active" {
			t.Errorf("user %+v", u)
		}
		links := f.audit(t, "acme", "identity.link")
		if len(links) != 1 || links[0].Details["how"] != "invitation" {
			t.Errorf("link events %+v", links)
		}
	})
	t.Run("a suspended user is refused", func(t *testing.T) {
		f := newFixture(t)
		ada := f.user("acme", directory.Profile{Email: "person@example.com"}, "correct horse battery")
		f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
		_, last := f.browser().signIn("google")
		_ = wantTokens(t, f, last)
		f.exec(`UPDATE users SET state = 'suspended' WHERE id = $1`, ada.ID)
		before := f.ssoCount()
		_, last = f.browser().signIn("google")
		wantAppError(t, last, "access_denied")
		if f.ssoCount() != before {
			t.Error("a session was started")
		}
	})
	t.Run("a user who is suspended between the steps is refused at the last one", func(t *testing.T) {
		f := newFixture(t)
		ada := f.user("acme", directory.Profile{Email: "person@example.com"}, "correct horse battery")
		f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
		b := f.browser()
		w, _ := b.signIn("google")
		_ = w
		// A second flow, stopped after the callback.
		b = f.browser()
		auth := b.get(authorizeURL("idp_hint", "google"))
		cb := b.throughProvider(b.get(auth.Header.Get("Location")))
		f.exec(`UPDATE users SET state = 'suspended' WHERE id = $1`, ada.ID)
		before := f.ssoCount()
		wantAppError(t, b.get(cb.callback.Header.Get("Location")), "access_denied")
		if f.ssoCount() != before {
			t.Error("a suspended user got a session")
		}
	})
}
