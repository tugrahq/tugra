package api_test

import (
	"errors"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/session"
)

func TestConsentsOfAUser(t *testing.T) {
	f := newFixture(t)
	s := signIn(t, f, "acme", "ada@acme.com")
	other := signIn(t, f, "acme", "bob@acme.com")
	for _, user := range []directory.User{s.user, other.user} {
		if err := directory.GrantConsent(ctx, f.pool, "acme", user.ID, "web", []string{"openid", "offline_access"}); err != nil {
			t.Fatal(err)
		}
	}
	path := "/tenants/acme/users/" + s.user.Subject() + "/consents"

	r := f.expect(t, 200, f.readonly, "GET", path, nil)
	if got := items(r); len(got) != 1 || got[0]["client_id"] != "web" || len(got[0]["scopes"].([]any)) != 2 {
		t.Fatalf("%s", r.raw)
	}
	f.expectError(t, 403, "insufficient_permission", f.readonly, "DELETE", path+"/web", nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", path+"/nothing", nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", path+"/%00", nil)

	f.expect(t, 204, f.root, "DELETE", path+"/web", nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", path+"/web", nil)
	if got := items(f.expect(t, 200, f.root, "GET", path, nil)); len(got) != 0 {
		t.Errorf("%v", got)
	}
	// Its sessions at the client end, those of another user stay.
	if s.refreshes(t, &s.linked) || s.refreshes(t, &s.direct) {
		t.Error("the sessions of the user at the client go on")
	}
	if !other.refreshes(t, &other.linked) {
		t.Error("the session of another user ended")
	}
	if !s.browserSignedIn(t) {
		t.Error("the browser sign-in ended")
	}
}

func TestClientRequireConsent(t *testing.T) {
	f := newFixture(t)
	body := map[string]any{"id": "third", "grants": []string{"authorization_code"}, "redirect_uris": []string{"https://third.example.com/cb"}, "require_consent": true}
	if r := f.expect(t, 201, f.root, "POST", "/tenants/acme/clients", body); r.body["require_consent"] != true {
		t.Fatalf("%s", r.raw)
	}
	body["id"], body["grants"] = "direct", []string{"authorization_code", "direct_sign_in"}
	f.expectError(t, 400, "invalid_request", f.root, "POST", "/tenants/acme/clients", body)
	body["id"] = "machine"
	body["grants"], body["redirect_uris"] = []string{"client_credentials"}, []string{}
	f.expectError(t, 400, "invalid_request", f.root, "POST", "/tenants/acme/clients", body)
	// A client without the setting says so.
	if r := f.expect(t, 200, f.root, "PUT", "/tenants/acme/clients/third", map[string]any{"grants": []string{"authorization_code"}}); r.body["require_consent"] != false {
		t.Errorf("%s", r.raw)
	}
}

// A sign-in without a browser has nobody to ask, so it gets no tokens for a
// client that requires consent.
func TestNoDirectSessionForAClientThatRequiresConsent(t *testing.T) {
	f := newFixture(t)
	s := signIn(t, f, "acme", "ada@acme.com")
	if _, err := f.pool.Exec(ctx, "UPDATE clients SET require_consent = true WHERE tenant_id = 'acme' AND id = 'web'"); err != nil {
		t.Fatal(err)
	}
	client, err := directory.GetClient(ctx, f.pool, "acme", "web")
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.GrantConsent(ctx, f.pool, "acme", s.user.ID, "web", client.Scopes); err != nil {
		t.Fatal(err)
	}
	if _, err := s.sessions.Start(ctx, "acme", publicURL+"/t/acme", s.user, client, "web"); !errors.Is(err, session.ErrConsentRequired) {
		t.Errorf("%v", err)
	}
}

func TestConsentsThatCannotBeRead(t *testing.T) {
	f := newFixture(t)
	s := signIn(t, f, "acme", "ada@acme.com")
	path := "/tenants/acme/users/" + s.user.Subject() + "/consents"
	f.expectError(t, 404, "not_found", f.root, "GET", "/tenants/acme/users/00000000-0000-0000-0000-000000000000/consents", nil)
	f.expectError(t, 404, "not_found", f.root, "GET", "/tenants/acme/users/nobody/consents", nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", "/tenants/acme/users/nobody/consents/web", nil)
	if _, err := f.pool.Exec(ctx, "ALTER TABLE consents RENAME TO consents_gone"); err != nil {
		t.Fatal(err)
	}
	if r := f.do(t, f.root, "GET", path, nil); r.status != 500 {
		t.Errorf("list: %s", r.raw)
	}
	if r := f.do(t, f.root, "DELETE", path+"/web", nil); r.status != 500 {
		t.Errorf("revoke: %s", r.raw)
	}
}
