package social_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idp/idptest"
)

const appleSub = "apple-sub-1" // the person of the fake Apple

// notify posts a notification to the endpoint of a tenant.
func (f *fixture) notify(tenant, contentType, body string) *http.Response {
	f.t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.url+"/t/"+tenant+"/login/social/apple/notifications", strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	_ = res.Body.Close()
	return res
}

// deliver posts a signed token as JSON, as Apple does, and returns the status.
func (f *fixture) deliver(tenant, token string) int {
	f.t.Helper()
	body, _ := json.Marshal(map[string]string{"payload": token})
	return f.notify(tenant, "application/json", string(body)).StatusCode
}

func (f *fixture) event(e idptest.EventToken) string {
	if e.Subject == "" {
		e.Subject = appleSub
	}
	return f.fake.EventToken("apple", e)
}

// appleUser signs a person in with Apple and returns the tokens. With a
// password the user exists before and is linked; without, Apple creates it.
func (f *fixture) appleUser(t *testing.T, withPassword bool) (directory.User, tokens) {
	t.Helper()
	if withPassword {
		ada := f.user("acme", directory.Profile{Email: "person@example.com"}, "correct horse battery")
		f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
	} else {
		f.configure("acme", "apple", true)
	}
	_, last := f.browser().signIn("apple")
	tok := wantTokens(t, f, last)
	u, ok := f.userByEmail("acme", "person@example.com")
	if !ok {
		t.Fatal("no user")
	}
	return u, tok
}

func (f *fixture) identities() int { return f.count(`SELECT count(*) FROM user_identities`) }

func (f *fixture) openSessions() int {
	return f.count(`SELECT count(*) FROM sessions WHERE ended_at IS NULL`) + f.count(`SELECT count(*) FROM sso_sessions WHERE ended_at IS NULL`)
}

func (f *fixture) refresh(t *testing.T, tok tokens) int {
	t.Helper()
	return f.tokenCall(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.body["refresh_token"].(string)}}).status
}

func (f *fixture) hasNotice(t *testing.T, text string) bool {
	t.Helper()
	for _, m := range f.inbox.Messages(t) {
		if strings.Contains(m.Data, text) {
			return true
		}
	}
	return false
}

func TestNotificationRevokesTheLink(t *testing.T) {
	for _, event := range []string{idp.EventConsentRevoked, idp.EventAccountDelete} {
		t.Run(event+" of a user who has a password", func(t *testing.T) {
			f := newFixture(t)
			ada, tok := f.appleUser(t, true)
			// A session that Apple did not sign in stays.
			f.exec(`INSERT INTO sessions (tenant_id, user_id, client_id, scopes, amr) VALUES ('acme', $1, 'web', '{openid}', '{pwd}')`, ada.ID)
			if f.refresh(t, tok) != http.StatusOK {
				t.Fatal("the refresh token does not work before")
			}
			if got := f.deliver("acme", f.event(idptest.EventToken{Type: event})); got != http.StatusOK {
				t.Fatalf("status %d", got)
			}
			if f.identities() != 0 {
				t.Error("the identity is still linked")
			}
			if f.refresh(t, tok) == http.StatusOK {
				t.Error("the refresh token still works")
			}
			if n := f.count(`SELECT count(*) FROM sessions WHERE ended_at IS NULL AND idp = 'apple'`) + f.count(`SELECT count(*) FROM sso_sessions WHERE ended_at IS NULL AND idp = 'apple'`); n != 0 {
				t.Errorf("%d sessions of Apple are open", n)
			}
			if f.count(`SELECT count(*) FROM sessions WHERE ended_at IS NULL AND amr = '{pwd}'`) != 1 {
				t.Error("the session with the password was ended")
			}
			u, _ := f.userByEmail("acme", "person@example.com")
			if u.State != "active" {
				t.Errorf("state %q", u.State)
			}
			notes := f.audit(t, "acme", "idp.notification")
			revokes := f.audit(t, "acme", "identity.revoke")
			if len(notes) != 1 || notes[0].Details["event"] != event || notes[0].Details["user_found"] != true || len(revokes) != 1 || revokes[0].Target.ID != directory.UUIDString(ada.ID) || revokes[0].Details["suspended"] != false {
				t.Fatalf("audit %+v %+v", notes, revokes)
			}
			if n := len(f.audit(t, "acme", "user.state_set")); n != 0 {
				t.Errorf("%d state events", n)
			}
			if !f.hasNotice(t, "stopped using Apple ID") {
				t.Error("the user did not get a notice")
			}
			if strings.Contains(string(mustJSON(t, notes[0].Details)), appleSub) {
				t.Error("the subject of Apple is in the audit event")
			}
		})
	}
	t.Run("a user with no other way to sign in is suspended, not deleted", func(t *testing.T) {
		f := newFixture(t)
		_, tok := f.appleUser(t, false)
		if got := f.deliver("acme", f.event(idptest.EventToken{Type: idp.EventAccountDelete})); got != http.StatusOK {
			t.Fatalf("status %d", got)
		}
		u, ok := f.userByEmail("acme", "person@example.com")
		if !ok || u.State != "suspended" {
			t.Fatalf("user %+v %v", u, ok)
		}
		if f.identities() != 0 || f.openSessions() != 0 || f.refresh(t, tok) == http.StatusOK {
			t.Error("something of the user is still open")
		}
		states := f.audit(t, "acme", "user.state_set")
		if len(states) != 1 || states[0].Details["state"] != "suspended" || states[0].Details["reason"] != "last_sign_in_method" {
			t.Errorf("state events %+v", states)
		}
		if revokes := f.audit(t, "acme", "identity.revoke"); len(revokes) != 1 || revokes[0].Details["suspended"] != true {
			t.Errorf("revoke events %+v", revokes)
		}
	})
	t.Run("the events of the email change nothing", func(t *testing.T) {
		f := newFixture(t)
		_, tok := f.appleUser(t, true)
		open := f.openSessions()
		for _, e := range []string{idp.EventEmailDisabled, idp.EventEmailEnabled} {
			if got := f.deliver("acme", f.event(idptest.EventToken{Type: e, Email: "x@privaterelay.appleid.com", PrivateEmail: true})); got != http.StatusOK {
				t.Fatalf("%s: status %d", e, got)
			}
		}
		if f.identities() != 1 || f.openSessions() != open || f.refresh(t, tok) != http.StatusOK {
			t.Error("an email event changed the account")
		}
		notes := f.audit(t, "acme", "idp.notification")
		if len(notes) != 2 || len(f.audit(t, "acme", "identity.revoke")) != 0 {
			t.Errorf("audit %+v", notes)
		}
		if strings.Contains(string(mustJSON(t, notes[0].Details)), "privaterelay") {
			t.Error("the address is in the audit event")
		}
	})
	t.Run("a person who is not known, and an event that is not known", func(t *testing.T) {
		f := newFixture(t)
		f.appleUser(t, true)
		if got := f.deliver("acme", f.event(idptest.EventToken{Type: idp.EventConsentRevoked, Subject: "stranger"})); got != http.StatusOK {
			t.Fatalf("status %d", got)
		}
		if got := f.deliver("acme", f.event(idptest.EventToken{Type: "something-new"})); got != http.StatusOK {
			t.Fatalf("status %d", got)
		}
		if f.identities() != 1 || len(f.audit(t, "acme", "identity.revoke")) != 0 {
			t.Error("something was revoked")
		}
		notes := f.audit(t, "acme", "idp.notification")
		if len(notes) != 2 || notes[0].Details["event"] != "unknown" || notes[1].Details["user_found"] != false {
			t.Errorf("audit %+v", notes)
		}
	})
	t.Run("events as a JSON object, and a form", func(t *testing.T) {
		f := newFixture(t)
		f.appleUser(t, true)
		tok := f.event(idptest.EventToken{Type: idp.EventConsentRevoked, EventsAsObject: true})
		if got := f.notify("acme", "application/x-www-form-urlencoded", url.Values{"payload": {tok}}.Encode()).StatusCode; got != http.StatusOK {
			t.Fatalf("status %d", got)
		}
		if f.identities() != 0 {
			t.Error("the identity is still linked")
		}
	})
	t.Run("a provider that is turned off still hears that a person left", func(t *testing.T) {
		f := newFixture(t)
		f.appleUser(t, true)
		f.setEnabled("acme", "apple", false)
		if got := f.deliver("acme", f.event(idptest.EventToken{Type: idp.EventConsentRevoked})); got != http.StatusOK || f.identities() != 0 {
			t.Errorf("status %d, identities %d", got, f.identities())
		}
	})
}

func TestNotificationIsRefused(t *testing.T) {
	good := idptest.EventToken{Type: idp.EventConsentRevoked}
	cases := map[string]func(f *fixture) string{
		"another audience": func(f *fixture) string {
			g := good
			g.Audience = "someone-else"
			return f.event(g)
		},
		"too old": func(f *fixture) string {
			g := good
			g.IssuedAt = time.Now().Add(-idp.MaxEventAge - time.Hour)
			return f.event(g)
		},
		"from the future": func(f *fixture) string {
			g := good
			g.IssuedAt = time.Now().Add(time.Hour)
			return f.event(g)
		},
		"a bad signature": func(f *fixture) string {
			f.fake.Set(idptest.BadSignature)
			defer f.fake.Clear()
			return f.event(good)
		},
		"another issuer": func(f *fixture) string {
			f.fake.Set(idptest.WrongIssuer)
			defer f.fake.Clear()
			return f.event(good)
		},
		"no algorithm": func(f *fixture) string {
			f.fake.Set(idptest.AlgNone)
			defer f.fake.Clear()
			return f.event(good)
		},
		"not a token": func(*fixture) string { return "a.b.c" },
	}
	for name, make := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.appleUser(t, true)
			open := f.openSessions()
			if got := f.deliver("acme", make(f)); got != http.StatusBadRequest {
				t.Fatalf("status %d", got)
			}
			if f.identities() != 1 || f.openSessions() != open {
				t.Error("a refused notification changed the account")
			}
			if len(f.audit(t, "acme", "idp.notification")) != 1 || f.audit(t, "acme", "idp.notification")[0].Outcome != "failure" {
				t.Errorf("audit %+v", f.audit(t, "acme", "idp.notification"))
			}
		})
	}
	t.Run("bodies that are not a notification", func(t *testing.T) {
		f := newFixture(t)
		tok := f.event(good)
		for name, c := range map[string][2]string{
			"another content type": {"text/plain", tok},
			"no content type":      {"", tok},
			"not json":             {"application/json", "{"},
			"no payload":           {"application/json", `{"other":"x"}`},
			"two objects":          {"application/json", `{"payload":"` + tok + `"}{}`},
			"two payloads":         {"application/x-www-form-urlencoded", url.Values{"payload": {tok, tok}}.Encode()},
			"too large":            {"application/json", `{"payload":"` + strings.Repeat("a", 40<<10) + `"}`},
		} {
			if got := f.notify("acme", c[0], c[1]).StatusCode; got != http.StatusBadRequest {
				t.Errorf("%s: status %d", name, got)
			}
		}
		if res := f.notify("acme", "application/json", `{"payload":"`+tok+`"}`); res.StatusCode != http.StatusOK {
			t.Errorf("the good one: %d", res.StatusCode)
		}
	})
	t.Run("a tenant that has not set Apple up", func(t *testing.T) {
		f := newFixture(t)
		if got := f.deliver("globex", f.event(good)); got != http.StatusBadRequest {
			t.Errorf("status %d", got)
		}
	})
	t.Run("a tenant that does not exist, and a GET", func(t *testing.T) {
		f := newFixture(t)
		if got := f.deliver("nobody", f.event(good)); got != http.StatusBadRequest {
			t.Errorf("status %d", got)
		}
		res, err := http.Get(f.url + "/t/acme/login/social/apple/notifications")
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("GET: %d", res.StatusCode)
		}
	})
	t.Run("the keys of Apple cannot be had", func(t *testing.T) {
		f := newFixture(t)
		f.appleUser(t, true)
		tok := f.event(good)
		f.fake.Set(idptest.JWKS500)
		body, _ := json.Marshal(map[string]string{"payload": tok})
		res := f.notify("acme", "application/json", string(body))
		if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") == "" || f.identities() != 1 {
			t.Errorf("status %d, retry-after %q", res.StatusCode, res.Header.Get("Retry-After"))
		}
		// The same event is accepted when Apple can be reached again: it was not remembered.
		f.fake.Clear()
		if got := f.deliver("acme", tok); got != http.StatusOK || f.identities() != 0 {
			t.Errorf("retry: status %d", got)
		}
	})
}

func TestNotificationReplay(t *testing.T) {
	f := newFixture(t)
	f.appleUser(t, true)
	tok := f.event(idptest.EventToken{Type: idp.EventConsentRevoked, ID: "jti-1"})
	if got := f.deliver("acme", tok); got != http.StatusOK || f.identities() != 0 {
		t.Fatalf("first: status %d", got)
	}
	// The person signs in again, and the old event is sent once more.
	_, last := f.browser().signIn("apple")
	_ = wantTokens(t, f, last)
	if f.identities() != 1 {
		t.Fatal("not linked again")
	}
	if got := f.deliver("acme", tok); got != http.StatusOK {
		t.Fatalf("replay: status %d", got)
	}
	if f.identities() != 1 || f.openSessions() == 0 {
		t.Error("a replayed event ended the new sign-in")
	}
	if n := len(f.audit(t, "acme", "idp.notification")); n != 1 {
		t.Errorf("%d notifications were handled", n)
	}
	// The same jti in another tenant is another event.
	f.configure("globex", "apple", false)
	if got := f.deliver("globex", tok); got != http.StatusOK || len(f.audit(t, "globex", "idp.notification")) != 1 {
		t.Errorf("another tenant: status %d", got)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if want := []string{"consent-revoked/handled", "consent-revoked/replayed", "consent-revoked/handled"}; strings.Join(f.notified, ",") != strings.Join(want, ",") {
		t.Errorf("metrics %v", f.notified)
	}
}

func TestNotificationOfAnotherTenantChangesNothing(t *testing.T) {
	f := newFixture(t)
	f.appleUser(t, true)
	f.configure("globex", "apple", false)
	// The token is good for globex too, because both use the same Apple application here. The person is not known in globex.
	if got := f.deliver("globex", f.event(idptest.EventToken{Type: idp.EventAccountDelete})); got != http.StatusOK {
		t.Fatalf("status %d", got)
	}
	if f.identities() != 1 || len(f.audit(t, "acme", "identity.revoke")) != 0 || len(f.audit(t, "globex", "identity.revoke")) != 0 {
		t.Error("a notification at globex changed acme")
	}
	if notes := f.audit(t, "globex", "idp.notification"); len(notes) != 1 || notes[0].Details["user_found"] != false {
		t.Errorf("audit %+v", notes)
	}
	// And the other way round: globex has a person with the same sub.
	g := f.user("globex", directory.Profile{Email: "person@example.com"}, "correct horse battery")
	f.exec(`INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('globex', $1, 'apple', $2)`, g.ID, appleSub)
	if got := f.deliver("acme", f.event(idptest.EventToken{Type: idp.EventAccountDelete})); got != http.StatusOK {
		t.Fatalf("status %d", got)
	}
	if f.count(`SELECT count(*) FROM user_identities WHERE tenant_id = 'globex'`) != 1 {
		t.Error("a notification at acme unlinked a person of globex")
	}
}

func TestNotificationOfAnOlderConsentIsStale(t *testing.T) {
	f := newFixture(t)
	f.appleUser(t, true)
	// The event is about a consent that ended an hour ago, but the person linked again since.
	old := time.Now().Add(-time.Hour)
	if got := f.deliver("acme", f.event(idptest.EventToken{Type: idp.EventConsentRevoked, EventTime: old})); got != http.StatusOK {
		t.Fatalf("status %d", got)
	}
	if f.identities() != 1 || f.openSessions() == 0 {
		t.Error("a stale event unlinked the new identity")
	}
	if len(f.audit(t, "acme", "identity.revoke")) != 0 {
		t.Error("a stale event was audited as a revocation")
	}
	if notes := f.audit(t, "acme", "idp.notification"); len(notes) != 1 || notes[0].Details["stale"] != true {
		t.Errorf("audit %+v", notes)
	}
	// An event of just before the link is still the one: the clocks differ.
	if got := f.deliver("acme", f.event(idptest.EventToken{Type: idp.EventConsentRevoked, EventTime: time.Now().Add(-30 * time.Second)})); got != http.StatusOK || f.identities() != 0 {
		t.Errorf("status %d, identities %d", got, f.identities())
	}
}

func TestNotificationFailureCanBeRetried(t *testing.T) {
	f := newFixture(t)
	f.appleUser(t, true)
	f.exec(`CREATE FUNCTION fail_unlink() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$`)
	f.exec(`CREATE TRIGGER fail_unlink BEFORE DELETE ON user_identities FOR EACH ROW EXECUTE FUNCTION fail_unlink()`)
	tok := f.event(idptest.EventToken{Type: idp.EventConsentRevoked, ID: "jti-retry"})
	if got := f.deliver("acme", tok); got != http.StatusInternalServerError {
		t.Fatalf("status %d", got)
	}
	if f.identities() != 1 {
		t.Fatal("the identity went")
	}
	f.exec(`DROP TRIGGER fail_unlink ON user_identities`)
	// Apple delivers it again: it is not taken for a replay.
	if got := f.deliver("acme", tok); got != http.StatusOK || f.identities() != 0 {
		t.Errorf("retry: status %d, identities %d", got, f.identities())
	}
	if strings.Contains(f.logs.String(), appleSub) {
		t.Error("the subject is in the log")
	}
}

func TestNotificationRateLimit(t *testing.T) {
	f := newFixture(t)
	body := `{"payload":"a.b.c"}`
	var last int
	for i := 0; i < 700 && last != http.StatusTooManyRequests; i++ {
		last = f.notify("acme", "application/json", body).StatusCode
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("no limit was reached, last status %d", last)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.notified[len(f.notified)-1] != "/rate_limited" {
		t.Errorf("metrics %v", f.notified[len(f.notified)-1])
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
