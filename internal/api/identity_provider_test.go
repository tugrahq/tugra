package api_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/declarative"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/saml/samltest"
)

const (
	googleSecret = "google-client-secret-that-must-not-leak"
	googleID     = "1234-abc.apps.example"
)

// appleKey returns a new .p8 key as PEM.
func appleKey(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func google(secret string) map[string]any {
	body := map[string]any{"enabled": true, "client_id": googleID, "allow_sign_up": true}
	if secret != "" {
		body["client_secret"] = secret
	}
	return body
}

func apple(key string) map[string]any {
	body := map[string]any{"enabled": true, "client_id": "com.example.services", "team_id": "TEAM123456", "key_id": "KEY1234567"}
	if key != "" {
		body["private_key"] = key
	}
	return body
}

func TestIdentityProviders(t *testing.T) {
	f := newFixture(t)
	const base = "/tenants/acme/identity-providers"
	key := appleKey(t)

	// Nothing is set: an empty list, and a provider without settings is not found.
	if r := f.expect(t, 200, f.root, "GET", base, nil); len(items(r)) != 0 {
		t.Errorf("list: %s", r.raw)
	}
	f.expectError(t, 404, "not_found", f.root, "GET", base+"/google", nil)
	f.expectError(t, 404, "not_found", f.root, "GET", base+"/Github", nil)
	f.expectError(t, 404, "not_found", f.root, "PUT", base+"/Github", google(googleSecret))
	f.expectError(t, 404, "not_found", f.root, "DELETE", base+"/google", nil)

	// Permissions: settings read and write, nothing less, and only the own tenant.
	f.expectError(t, 403, "insufficient_permission", f.limited, "GET", base, nil)
	f.expectError(t, 403, "insufficient_permission", f.readonly, "GET", base+"/google", nil)
	f.expectError(t, 403, "insufficient_permission", f.limited, "PUT", base+"/google", google(googleSecret))
	f.expectError(t, 403, "insufficient_permission", f.limited, "DELETE", base+"/google", nil)
	f.expectError(t, 401, "invalid_token", f.globex, "GET", base, nil)
	f.expectError(t, 401, "invalid_token", f.globex, "PUT", base+"/google", google(googleSecret))
	f.expectError(t, 401, "invalid_token", "", "GET", base, nil)

	put := f.expect(t, 200, f.root, "PUT", base+"/google", google(googleSecret))
	got := f.expect(t, 200, f.root, "GET", base+"/google", nil)
	for _, r := range []reply{put, got} {
		if r.body["provider"] != "google" || r.body["enabled"] != true || r.body["client_id"] != googleID || r.body["allow_sign_up"] != true ||
			r.body["client_secret_set"] != true || r.body["private_key_set"] != false || r.body["locked"] != false ||
			r.body["redirect_uri"] != publicURL+"/t/acme/login/social/google/callback" || r.body["notification_url"] != nil ||
			strings.Contains(r.raw, googleSecret) || r.body["client_secret"] != nil || r.body["private_key"] != nil {
			t.Errorf("google: %s", r.raw)
		}
	}
	if r := f.expect(t, 200, f.root, "PUT", base+"/apple", apple(key)); r.body["private_key_set"] != true || r.body["team_id"] != "TEAM123456" ||
		r.body["key_id"] != "KEY1234567" || r.body["redirect_uri"] != publicURL+"/t/acme/login/social/apple/callback" ||
		r.body["notification_url"] != publicURL+"/t/acme/login/social/apple/notifications" ||
		r.body["allow_sign_up"] != false || strings.Contains(r.raw, "PRIVATE KEY") {
		t.Errorf("apple: %s", r.raw)
	}
	list := items(f.expect(t, 200, f.root, "GET", base, nil))
	if len(list) != 2 || list[0]["provider"] != "apple" || list[1]["provider"] != "google" {
		t.Errorf("list: %v", list)
	}
	// The system administrator reaches every tenant.
	f.expect(t, 200, f.system, "GET", base+"/google", nil)

	// The secret that is left out stays while the application at the provider stays the same.
	again := google("")
	again["enabled"] = false
	f.expect(t, 200, f.root, "PUT", base+"/google", again)
	cfg, err := f.idps.Effective(ctx, "acme", "google")
	if err != nil || string(cfg.ClientSecret) != googleSecret || cfg.Enabled {
		t.Errorf("kept secret: %+v %v", cfg, err)
	}
	// A changed client id needs a new secret: nobody can have the secret sent to an application of their choice.
	moved := google("")
	moved["client_id"] = "attacker.apps.example"
	f.expectError(t, 400, "invalid_request", f.root, "PUT", base+"/google", moved)
	moved["client_secret"] = "another-secret"
	f.expect(t, 200, f.root, "PUT", base+"/google", moved)
	// The same for the team and the key id of Apple.
	changed := apple("")
	changed["team_id"] = "OTHERTEAM1"
	f.expectError(t, 400, "invalid_request", f.root, "PUT", base+"/apple", changed)
	f.expect(t, 200, f.root, "PUT", base+"/apple", apple(""))

	// Values that are not valid.
	for name, bad := range map[string]map[string]any{
		"no client id":       {"enabled": true, "client_secret": "s"},
		"empty client id":    {"enabled": true, "client_id": "", "client_secret": "s"},
		"long client id":     {"enabled": true, "client_id": strings.Repeat("a", 256), "client_secret": "s"},
		"control in id":      {"enabled": true, "client_id": "a\x01b", "client_secret": "s"},
		"unknown field":      {"enabled": true, "client_id": googleID, "client_secret": "s", "url": "https://evil.example"},
		"apple fields":       {"enabled": true, "client_id": googleID, "client_secret": "s", "team_id": "TEAM123456"},
		"long secret":        {"enabled": true, "client_id": googleID, "client_secret": strings.Repeat("s", 1025)},
		"no secret ever":     {"enabled": true, "client_id": "fresh.apps.example"},
		"private key google": {"enabled": true, "client_id": googleID, "private_key": key},
	} {
		if r := f.do(t, f.root, "PUT", base+"/google", bad); r.status != 400 || r.body["error"] != "invalid_request" || strings.Contains(r.raw, "PRIVATE KEY") {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}
	notAKey := apple("")
	notAKey["private_key"] = "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n"
	for name, bad := range map[string]map[string]any{
		"not a key":  notAKey,
		"no team":    {"enabled": true, "client_id": "a.b", "key_id": "KEY1234567", "private_key": key},
		"bad key id": {"enabled": true, "client_id": "a.b", "team_id": "TEAM123456", "key_id": "bad id!", "private_key": key},
		"secret":     {"enabled": true, "client_id": "a.b", "team_id": "TEAM123456", "key_id": "KEY1234567", "private_key": key, "client_secret": "s"},
	} {
		if r := f.do(t, f.root, "PUT", base+"/apple", bad); r.status != 400 || r.body["error"] != "invalid_request" || strings.Contains(r.raw, "bm90IGEga2V5") {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}
	for _, body := range []any{nil, "null", "[]", `{"enabled": true, "client_id": "a", "client_secret": null}`} {
		if r := f.do(t, f.root, "PUT", base+"/google", body); r.status == 500 {
			t.Errorf("%v: %d %s", body, r.status, r.raw)
		}
	}

	// The system realm has no providers.
	f.expectError(t, 404, "not_found", f.system, "GET", "/tenants/system/identity-providers", nil)
	f.expectError(t, 404, "not_found", f.system, "GET", "/tenants/system/identity-providers/google", nil)
	f.expectError(t, 404, "not_found", f.system, "PUT", "/tenants/system/identity-providers/google", google(googleSecret))
	f.expectError(t, 404, "not_found", f.system, "DELETE", "/tenants/system/identity-providers/google", nil)
	// Tenants do not see each other's providers.
	if r := f.expect(t, 200, f.globex, "GET", "/tenants/globex/identity-providers", nil); len(items(r)) != 0 {
		t.Errorf("globex: %s", r.raw)
	}

	f.expect(t, 204, f.root, "DELETE", base+"/google", nil)
	f.expectError(t, 404, "not_found", f.root, "GET", base+"/google", nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", base+"/google", nil)
	f.expect(t, 204, f.root, "DELETE", base+"/apple", nil)

	// The audit events say what changed and never a secret.
	dump := f.auditDump(t)
	for _, want := range []string{`"action":"idp.update"`, `"target_type":"idp"`, `"target_id":"google"`, `"target_id":"apple"`,
		`"provider": "google"`, `"removed": true`, `"allow_sign_up": true`, `"client_id_set": true`} {
		if !strings.Contains(dump, want) {
			t.Errorf("no event with %s in\n%s", want, dump)
		}
	}
	for _, secret := range []string{googleSecret, "another-secret", "PRIVATE KEY", googleID, "attacker"} {
		if strings.Contains(dump, secret) {
			t.Errorf("an event holds %q", secret)
		}
	}
}

func TestIdentityProvidersOfTheFileAreLocked(t *testing.T) {
	f := newFixture(t)
	file, err := declarative.Parse([]byte("version: 1\ntenants:\n  - id: filed\n    name: Filed\n    identity_providers:\n      google: {client_id: filed.apps.example, client_secret: s3cret-from-file}\n"), declarative.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := declarative.Apply(ctx, f.pool, file, f.mail, f.idps, nil, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	const path = "/tenants/filed/identity-providers/google"
	if r := f.expect(t, 200, f.system, "GET", path, nil); r.body["locked"] != true || r.body["enabled"] != true || strings.Contains(r.raw, "s3cret-from-file") {
		t.Errorf("not locked: %s", r.raw)
	}
	f.expectError(t, 409, "managed_by_configuration", f.system, "PUT", path, google(googleSecret))
	f.expectError(t, 409, "managed_by_configuration", f.system, "DELETE", path, nil)
}

// identityUsers are users of acme a user with a password and one with none, each
// with a Google identity.
type identityUsers struct {
	withPassword, socialOnly, root string
}

func linkUsers(t *testing.T, f fixture) identityUsers {
	t.Helper()
	acme := "/tenants/acme/users"
	var u identityUsers
	u.withPassword = f.expect(t, 201, f.root, "POST", acme, map[string]any{"email": "ada@acme.example", "password": "a long password to set"}).body["id"].(string)
	f.expect(t, 204, f.root, "PUT", acme+"/"+u.withPassword+"/email-verified", nil)
	link := func(email, subject string) string {
		t.Helper()
		r, err := directory.ResolveSocial(ctx, f.pool, "acme", directory.SocialClaims{Provider: "google", Subject: subject, Email: email, EmailVerified: true}, true)
		if err != nil {
			t.Fatal(err)
		}
		return directory.UUIDString(r.User.ID)
	}
	if got := link("ada@acme.example", "sub-ada"); got != u.withPassword {
		t.Fatalf("the sign-in linked to %s", got)
	}
	u.socialOnly = link("grace@acme.example", "sub-grace")
	// A user who holds permissions that the limited caller lacks.
	u.root = f.expect(t, 201, f.root, "POST", acme, map[string]any{"email": "boss@acme.example", "password": "a long password to set"}).body["id"].(string)
	f.expect(t, 204, f.root, "PUT", acme+"/"+u.root+"/roles/root-role", nil)
	f.expect(t, 204, f.root, "PUT", acme+"/"+u.root+"/email-verified", nil)
	if got := link("boss@acme.example", "sub-boss"); got != u.root {
		t.Fatalf("the sign-in linked to %s", got)
	}
	return u
}

func TestUserIdentities(t *testing.T) {
	f := newFixture(t)
	u := linkUsers(t, f)
	acme := "/tenants/acme/users/"

	// Reading needs users:read, which the read-only caller has.
	list := items(f.expect(t, 200, f.readonly, "GET", acme+u.withPassword+"/identities", nil))
	if len(list) != 1 || list[0]["provider"] != "google" || list[0]["email"] != "ada@acme.example" || list[0]["created_at"] == nil ||
		list[0]["last_sign_in_at"] == nil || list[0]["id"] == nil || list[0]["subject"] != nil {
		t.Fatalf("identities: %v", list)
	}
	id := list[0]["id"].(string)
	f.expectError(t, 404, "not_found", f.root, "GET", acme+"00000000-0000-0000-0000-000000000000/identities", nil)
	f.expectError(t, 404, "not_found", f.root, "GET", acme+"not-a-uuid/identities", nil)
	f.expectError(t, 401, "invalid_token", f.globex, "GET", acme+u.withPassword+"/identities", nil)
	f.expectError(t, 403, "insufficient_permission", f.readonly, "DELETE", acme+u.withPassword+"/identities/"+id, nil)

	// The last way to sign in stays: this user has no password.
	social := items(f.expect(t, 200, f.root, "GET", acme+u.socialOnly+"/identities", nil))
	f.expectError(t, 409, "last_sign_in_method", f.root, "DELETE", acme+u.socialOnly+"/identities/"+social[0]["id"].(string), nil)
	if got := items(f.expect(t, 200, f.root, "GET", acme+u.socialOnly+"/identities", nil)); len(got) != 1 {
		t.Errorf("the identity went: %v", got)
	}
	// An identity of another user, an unknown one, a malformed one.
	f.expectError(t, 404, "not_found", f.root, "DELETE", acme+u.withPassword+"/identities/"+social[0]["id"].(string), nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", acme+u.withPassword+"/identities/00000000-0000-0000-0000-000000000000", nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", acme+u.withPassword+"/identities/zzz", nil)

	// The escalation guard of the other user changes: a user who holds permissions the caller lacks.
	boss := items(f.expect(t, 200, f.root, "GET", acme+u.root+"/identities", nil))
	f.expectError(t, 403, "escalation", f.limited, "DELETE", acme+u.root+"/identities/"+boss[0]["id"].(string), nil)
	if got := items(f.expect(t, 200, f.root, "GET", acme+u.root+"/identities", nil)); len(got) != 1 {
		t.Errorf("a refused unlink went through: %v", got)
	}

	// A user with a password can lose the identity.
	f.expect(t, 204, f.root, "DELETE", acme+u.withPassword+"/identities/"+id, nil)
	if got := items(f.expect(t, 200, f.root, "GET", acme+u.withPassword+"/identities", nil)); len(got) != 0 {
		t.Errorf("identities after unlink: %v", got)
	}
	f.expectError(t, 404, "not_found", f.root, "DELETE", acme+u.withPassword+"/identities/"+id, nil)

	// A deleted user has none to show.
	f.expect(t, 204, f.root, "DELETE", acme+u.withPassword, nil)
	f.expectError(t, 404, "not_found", f.root, "GET", acme+u.withPassword+"/identities", nil)

	var unlinks []string
	for _, line := range strings.Split(f.auditDump(t), "\n") {
		if strings.Contains(line, `"action":"identity.unlink","outcome":"success"`) {
			unlinks = append(unlinks, line)
		}
	}
	if len(unlinks) != 1 || !strings.Contains(unlinks[0], `"outcome":"success"`) || !strings.Contains(unlinks[0], `"target_type":"identity"`) ||
		!strings.Contains(unlinks[0], `"target_id":"`+id+`"`) || !strings.Contains(unlinks[0], `"idp": "google"`) {
		t.Errorf("unlink events: %v", unlinks)
	}
	for _, event := range unlinks {
		if strings.Contains(event, "ada@acme.example") || strings.Contains(event, "sub-ada") {
			t.Errorf("an event holds personal data: %s", event)
		}
	}
	// The refused unlinks left no event of the success kind, and the escalation one is denied.
	if dump := f.auditDump(t); !strings.Contains(dump, `"action":"identity.unlink","outcome":"denied"`) {
		t.Errorf("no denied event")
	}
}

// Every route has the permission of its resource. This is the matrix of the callers
// that exist in the fixture against the routes of this feature.
func TestIdentityRoutesAuthorisationMatrix(t *testing.T) {
	f := newFixture(t)
	u := linkUsers(t, f)
	f.expect(t, 200, f.root, "PUT", "/tenants/acme/identity-providers/google", google(googleSecret))
	id := items(f.expect(t, 200, f.root, "GET", "/tenants/acme/users/"+u.withPassword+"/identities", nil))[0]["id"].(string)
	type call struct {
		method, path string
		body         any
	}
	calls := map[string]call{
		"list providers":   {"GET", "/tenants/acme/identity-providers", nil},
		"get provider":     {"GET", "/tenants/acme/identity-providers/google", nil},
		"put provider":     {"PUT", "/tenants/acme/identity-providers/google", google("")},
		"delete provider":  {"DELETE", "/tenants/acme/identity-providers/apple", nil},
		"list identities":  {"GET", "/tenants/acme/users/" + u.withPassword + "/identities", nil},
		"unlink identity":  {"DELETE", "/tenants/acme/users/" + u.withPassword + "/identities/" + id, nil},
		"list in globex":   {"GET", "/tenants/globex/identity-providers", nil},
		"put in globex":    {"PUT", "/tenants/globex/identity-providers/google", google(googleSecret)},
		"identities elsew": {"GET", "/tenants/globex/users/" + u.withPassword + "/identities", nil},
	}
	for name, c := range calls {
		if r := f.do(t, "", c.method, c.path, c.body); r.status != 401 {
			t.Errorf("anonymous %s: %d", name, r.status)
		}
	}
	// users:read only: may list identities, nothing else.
	for name, c := range calls {
		want := 403
		switch name {
		case "list identities":
			want = 200
		case "list in globex", "put in globex", "identities elsew":
			want = 401
		}
		if r := f.do(t, f.readonly, c.method, c.path, c.body); r.status != want {
			t.Errorf("readonly %s: %d %s, want %d", name, r.status, r.raw, want)
		}
	}
	// users and clients and roles, but no settings: identities yes, providers no.
	for name, c := range calls {
		want := 403
		switch name {
		case "list identities", "unlink identity":
			want = map[string]int{"list identities": 200, "unlink identity": 204}[name]
		case "list in globex", "put in globex", "identities elsew":
			want = 401
		}
		if r := f.do(t, f.limited, c.method, c.path, c.body); r.status != want {
			t.Errorf("limited %s: %d %s, want %d", name, r.status, r.raw, want)
		}
	}
	// The globex administrator reaches only globex.
	for name, c := range calls {
		want := 401
		if strings.Contains(name, "globex") {
			want = map[string]int{"list in globex": 200, "put in globex": 200}[name]
		}
		if name == "identities elsew" {
			want = 404
		}
		if r := f.do(t, f.globex, c.method, c.path, c.body); r.status != want {
			t.Errorf("globex %s: %d %s, want %d", name, r.status, r.raw, want)
		}
	}
	// Methods the routes do not have.
	for _, m := range []string{"POST", "PATCH"} {
		if r := f.do(t, f.root, m, "/tenants/acme/identity-providers/google", nil); r.status != 405 {
			t.Errorf("%s: %d", m, r.status)
		}
		if r := f.do(t, f.root, m, "/tenants/acme/users/"+u.withPassword+"/identities", nil); r.status != 405 {
			t.Errorf("%s identities: %d", m, r.status)
		}
	}
}

func TestIdentityProviderAdditionalClientIDs(t *testing.T) {
	f := newFixture(t)
	const base = "/tenants/acme/identity-providers"
	body := google(googleSecret)
	body["additional_client_ids"] = []string{"android.apps.example", "ios.apps.example"}
	put := f.expect(t, 200, f.root, "PUT", base+"/google", body)
	got, _ := put.body["additional_client_ids"].([]any)
	if len(got) != 2 || got[0] != "android.apps.example" || got[1] != "ios.apps.example" {
		t.Errorf("put: %s", put.raw)
	}
	if r := f.expect(t, 200, f.root, "GET", base+"/google", nil); len(r.body["additional_client_ids"].([]any)) != 2 {
		t.Errorf("get: %s", r.raw)
	}
	// A provider without the list says so with an empty list, not with null.
	f.expect(t, 200, f.root, "PUT", base+"/apple", apple(appleKey(t)))
	if r := f.expect(t, 200, f.root, "GET", base+"/apple", nil); r.body["additional_client_ids"] == nil {
		t.Errorf("apple: %s", r.raw)
	}
	for name, ids := range map[string]any{
		"twice": []string{"a.example", "a.example"}, "the client id": []string{googleID}, "a space": []string{"a b"},
		"too many": []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11"},
	} {
		bad := google(googleSecret)
		bad["additional_client_ids"] = ids
		f.expectError(t, 400, "invalid_request", f.root, "PUT", base+"/google", bad)
		_ = name
	}
}

func TestIdentityProviderPolicy(t *testing.T) {
	f := newFixture(t)
	const base = "/tenants/acme/identity-providers"
	for _, r := range []directory.Role{
		{ID: "member", Name: "Member"},
		{ID: "operator", Name: "Operator", Permissions: []string{"tugra:users:write"}},
		{ID: "idp-admin-role", Permissions: []string{"tugra:settings:read", "tugra:settings:write"}},
	} {
		if err := directory.CreateRole(ctx, f.pool, "acme", r); err != nil {
			t.Fatal(err)
		}
	}
	if err := directory.CreateClient(ctx, f.pool, "acme", directory.Client{ID: "idp-admin", Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}); err != nil {
		t.Fatal(err)
	}
	if err := directory.AssignClientRole(ctx, f.pool, "acme", "idp-admin", "idp-admin-role"); err != nil {
		t.Fatal(err)
	}
	admin := f.token(t, "acme", "idp-admin")

	body := google(googleSecret)
	body["default_roles"] = []string{"member"}
	body["allowed_domains"] = []string{"acme.example"}
	put := f.expect(t, 200, admin, "PUT", base+"/google", body)
	if got, _ := put.body["default_roles"].([]any); len(got) != 1 || got[0] != "member" {
		t.Errorf("default_roles: %s", put.raw)
	}
	if got, _ := put.body["allowed_domains"].([]any); len(got) != 1 || got[0] != "acme.example" {
		t.Errorf("allowed_domains: %s", put.raw)
	}
	// A provider without them says so with empty lists, not with null.
	f.expect(t, 200, f.root, "PUT", base+"/apple", apple(appleKey(t)))
	if r := f.expect(t, 200, f.root, "GET", base+"/apple", nil); r.body["default_roles"] == nil || r.body["allowed_domains"] == nil {
		t.Errorf("apple: %s", r.raw)
	}

	// The roles go to whoever signs up: the caller may name only roles that the caller could assign.
	body["default_roles"] = []string{"operator"}
	f.expectError(t, 403, "escalation", admin, "PUT", base+"/google", body)
	f.expect(t, 200, f.root, "PUT", base+"/google", body)
	body["default_roles"] = []string{"nobody"}
	f.expectError(t, 400, "invalid_request", f.root, "PUT", base+"/google", body)
	delete(body, "default_roles")
	for name, domains := range map[string]any{
		"upper case": []string{"Acme.example"}, "wildcard": []string{"*.acme.example"}, "twice": []string{"a.example", "a.example"},
	} {
		bad := google(googleSecret)
		bad["allowed_domains"] = domains
		f.expectError(t, 400, "invalid_request", f.root, "PUT", base+"/google", bad)
		_ = name
	}
}

const entraIssuer = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"

func entra(secret string) map[string]any {
	body := map[string]any{
		"enabled": true, "client_id": "entra-app", "issuer": entraIssuer, "scopes": []string{"offline_access"},
		"button_label": "Acme staff", "allow_sign_up": true,
	}
	if secret != "" {
		body["client_secret"] = secret
	}
	return body
}

func TestGenericIdentityProviders(t *testing.T) {
	f := newFixture(t)
	const base = "/tenants/acme/identity-providers"
	const secret = "entra-client-secret-that-must-not-leak"

	put := f.expect(t, 200, f.root, "PUT", base+"/corp-entra", entra(secret))
	got := f.expect(t, 200, f.root, "GET", base+"/corp-entra", nil)
	for _, r := range []reply{put, got} {
		if r.body["provider"] != "corp-entra" || r.body["type"] != "oidc" || r.body["issuer"] != entraIssuer || r.body["client_id"] != "entra-app" ||
			r.body["button_label"] != "Acme staff" || r.body["email_trust"] != "claim" || r.body["client_secret_set"] != true || r.body["locked"] != false ||
			r.body["redirect_uri"] != publicURL+"/t/acme/login/social/corp-entra/callback" || strings.Contains(r.raw, secret) || r.body["link_by_email"] == true {
			t.Errorf("generic provider: %s", r.raw)
		}
	}
	// Google and Apple show their type, and none of the generic settings.
	g := f.expect(t, 200, f.root, "PUT", base+"/google", google(googleSecret))
	if g.body["type"] != "google" || g.body["issuer"] != nil || g.body["email_trust"] != nil {
		t.Errorf("google: %s", g.raw)
	}
	if list := items(f.expect(t, 200, f.root, "GET", base, nil)); len(list) != 2 || list[0]["provider"] != "corp-entra" {
		t.Errorf("list: %v", list)
	}
	// The secret stays when it is left out; a new issuer needs a new one.
	f.expect(t, 200, f.root, "PUT", base+"/corp-entra", entra(""))
	if cfg, err := f.idps.Effective(ctx, "acme", "corp-entra"); err != nil || string(cfg.ClientSecret) != secret {
		t.Errorf("kept secret: %v", err)
	}
	moved := entra("")
	moved["issuer"] = "https://login.microsoftonline.com/99999999-2222-3333-4444-555555555555/v2.0"
	f.expectError(t, 400, "invalid_request", f.root, "PUT", base+"/corp-entra", moved)

	// Slugs that are not one are not found; values that are not valid are refused.
	for _, slug := range []string{"Corp", "ab", "a--b", "oidc", "test", "a.b"} {
		f.expectError(t, 404, "not_found", f.root, "PUT", base+"/"+slug, entra(secret))
	}
	for name, mutate := range map[string]func(map[string]any){
		"no issuer":      func(b map[string]any) { delete(b, "issuer") },
		"http":           func(b map[string]any) { b["issuer"] = "http://idp.example.com" },
		"trailing slash": func(b map[string]any) { b["issuer"] = "https://idp.example.com/" },
		"common":         func(b map[string]any) { b["issuer"] = "https://login.microsoftonline.com/common/v2.0" },
		"private host":   func(b map[string]any) { b["issuer"] = "https://localhost" },
		"bad scope":      func(b map[string]any) { b["scopes"] = []string{"a b"} },
		"bad trust":      func(b map[string]any) { b["email_trust"] = "always" },
		"trust no list":  func(b map[string]any) { b["email_trust"] = "allowed_domains" },
		"unknown field":  func(b map[string]any) { b["userinfo"] = true },
	} {
		body := entra(secret)
		mutate(body)
		if r := f.do(t, f.root, "PUT", base+"/other-idp", body); r.status != 400 || strings.Contains(r.raw, secret) {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}
	if r := f.do(t, f.root, "PUT", base+"/google", map[string]any{"client_id": "a.b", "client_secret": "s", "issuer": entraIssuer}); r.status != 400 {
		t.Errorf("issuer on google: %d", r.status)
	}
	f.expect(t, 204, f.root, "DELETE", base+"/corp-entra", nil)
	f.expectError(t, 404, "not_found", f.root, "GET", base+"/corp-entra", nil)
}

// A write that turns link_by_email on can take over any user of the tenant, so
// it needs every tugra: permission, and allowed_domains.
func TestLinkByEmailNeedsEveryManagementPermission(t *testing.T) {
	f := newFixture(t)
	const base = "/tenants/acme/identity-providers/corp-entra"
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "settings-role", Permissions: []string{"tugra:settings:read", "tugra:settings:write"}}))
	must(directory.CreateClient(ctx, f.pool, "acme", directory.Client{ID: "settings-admin", Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))
	must(directory.AssignClientRole(ctx, f.pool, "acme", "settings-admin", "settings-role"))
	settings := f.token(t, "acme", "settings-admin")

	link := entra("secret-value")
	link["link_by_email"] = true
	// Without a domain list, nobody may turn it on.
	f.expectError(t, 400, "invalid_request", f.root, "PUT", base, link)
	link["allowed_domains"] = []string{"acme.example"}
	f.expectError(t, 403, "escalation", settings, "PUT", base, link)
	if r := f.expect(t, 200, f.root, "PUT", base, link); r.body["link_by_email"] != true {
		t.Errorf("root: %s", r.raw)
	}
	// With it on, the caller who lacks the permissions cannot keep it on while
	// changing the domains, but can turn it off.
	link["allowed_domains"] = []string{"attacker.example"}
	f.expectError(t, 403, "escalation", settings, "PUT", base, link)
	delete(link, "link_by_email")
	if r := f.expect(t, 200, settings, "PUT", base, link); r.body["link_by_email"] == true {
		t.Errorf("turned off: %s", r.raw)
	}
	// And the audit event says what the setting was, without a secret.
	events := f.expect(t, 200, f.root, "GET", "/tenants/acme/audit-events?action=idp.update", nil)
	if strings.Contains(events.raw, "secret-value") || !strings.Contains(events.raw, `"link_by_email":true`) {
		t.Errorf("audit: %s", events.raw)
	}
}

func TestIdentityProviderDiscoveryTest(t *testing.T) {
	f := newFixture(t)
	const base = "/tenants/acme/identity-providers/corp"
	f.expect(t, 200, f.root, "PUT", base, entra("secret-value"))
	// The stored issuer is https, as the rules say; the fake is plain http on
	// loopback, which only this test installation allows.
	if _, err := f.pool.Exec(context.Background(), `UPDATE identity_providers SET issuer = $1 WHERE provider = 'corp'`, f.oidc.Issuer()); err != nil {
		t.Fatal(err)
	}
	if r := f.expect(t, 200, f.root, "POST", base+"/test", nil); r.body["ok"] != true || r.body["error"] != nil || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("a good issuer: %s", r.raw)
	}
	for fault, want := range map[string]string{"500": "bad_response", "notjson": "bad_response", "redirect": "bad_response", "huge": "too_large"} {
		for _, endpoint := range []string{"discovery", "jwks"} {
			f.oidc.SetFault(endpoint, fault)
			r := f.expect(t, 200, f.root, "POST", base+"/test", nil)
			if r.body["ok"] != false || r.body["error"] != want {
				t.Errorf("%s %s: %s", endpoint, fault, r.raw)
			}
			// Nothing of the server is in the answer.
			if strings.Contains(r.raw, "127.0.0.1") || strings.Contains(r.raw, "realms") || len(r.body) != 2 {
				t.Errorf("%s %s leaks: %s", endpoint, fault, r.raw)
			}
			f.oidc.SetFault(endpoint, "")
		}
	}
	f.oidc.SetDocumentIssuer("https://other.example/realms/x")
	if r := f.expect(t, 200, f.root, "POST", base+"/test", nil); r.body["error"] != "bad_response" {
		t.Errorf("another issuer: %s", r.raw)
	}
	f.oidc.SetDocumentIssuer("")

	// What the installation does not allow is a class, not a try. The policy of
	// this fixture allows loopback only: a private address is refused.
	if _, err := f.pool.Exec(context.Background(), `UPDATE identity_providers SET issuer = 'https://10.0.0.5/realms/x' WHERE provider = 'corp'`); err != nil {
		t.Fatal(err)
	}
	if r := f.expect(t, 200, f.root, "POST", base+"/test", nil); r.body["error"] != "blocked_address" || strings.Contains(r.raw, "10.0.0.5") {
		t.Errorf("private address: %s", r.raw)
	}

	// Who and what may be tested.
	f.expectError(t, 403, "insufficient_permission", f.readonly, "POST", base+"/test", nil)
	f.expectError(t, 404, "not_found", f.root, "POST", "/tenants/acme/identity-providers/other-idp/test", nil)
	f.expectError(t, 404, "not_found", f.system, "POST", "/tenants/system/identity-providers/corp/test", nil)
	f.expect(t, 200, f.root, "PUT", "/tenants/acme/identity-providers/google", google("g-secret"))
	f.expectError(t, 400, "invalid_request", f.root, "POST", "/tenants/acme/identity-providers/google/test", nil)

	// Each test is audited without the issuer.
	events := f.expect(t, 200, f.root, "GET", "/tenants/acme/audit-events?action=idp.test", nil)
	if !strings.Contains(events.raw, `"action":"idp.test"`) || !strings.Contains(events.raw, `"error":"blocked_address"`) || strings.Contains(events.raw, "10.0.0.5") || strings.Contains(events.raw, "127.0.0.1") {
		t.Errorf("audit: %s", events.raw)
	}

	// And the number of tests is limited.
	limited := 0
	for range 12 {
		if r := f.do(t, f.root, "POST", base+"/test", nil); r.status == 429 {
			limited++
		}
	}
	if limited == 0 {
		t.Error("tests are not rate limited")
	}
}

func samlIdP(t *testing.T) *samltest.IdP {
	t.Helper()
	i := samltest.New(t, "https://idp.example.com/entity")
	i.SSOURL = "https://idp.example.com/sso"
	return i
}

func TestSAMLIdentityProvider(t *testing.T) {
	f := newFixture(t)
	const base = "/tenants/acme/identity-providers/okta"
	i := samlIdP(t)
	body := map[string]any{
		"type": "saml", "enabled": true, "client_id": publicURL + "/t/acme/saml/okta/metadata", "metadata_xml": i.MetadataXML(),
		"button_label": "Okta", "email_attribute": "mail", "allow_sign_up": true,
	}
	put := f.expect(t, 200, f.root, "PUT", base, body)
	got := f.expect(t, 200, f.root, "GET", base, nil)
	for _, r := range []reply{put, got} {
		certs, _ := r.body["certificates"].([]any)
		if r.body["type"] != "saml" || r.body["issuer"] != "https://idp.example.com/entity" || r.body["sso_url"] != "https://idp.example.com/sso" ||
			len(certs) != 1 || r.body["email_attribute"] != "mail" || r.body["acs_url"] != publicURL+"/t/acme/login/saml/okta/acs" || r.body["sp_metadata_url"] != publicURL+"/t/acme/saml/okta/metadata" ||
			r.body["client_secret_set"] != false || r.body["metadata_fetched_at"] == nil || strings.Contains(r.raw, "metadata_xml") ||
			r.body["email_trust"] != "claim" {
			t.Errorf("saml provider: %s", r.raw)
		}
	}
	// The same body again keeps the settings; the list shows the type.
	f.expect(t, 200, f.root, "PUT", base, body)
	if list := items(f.expect(t, 200, f.root, "GET", "/tenants/acme/identity-providers", nil)); len(list) != 1 || list[0]["type"] != "saml" {
		t.Errorf("list: %v", list)
	}
	// What is not valid.
	for name, mod := range map[string]func(map[string]any){
		"no metadata":      func(b map[string]any) { delete(b, "metadata_xml") },
		"both":             func(b map[string]any) { b["metadata_url"] = "https://idp.example.com/m" },
		"not metadata":     func(b map[string]any) { b["metadata_xml"] = "<a/>" },
		"a secret":         func(b map[string]any) { b["client_secret"] = "x" },
		"an issuer":        func(b map[string]any) { b["issuer"] = "https://x.example.com" },
		"a long attribute": func(b map[string]any) { b["name_attribute"] = strings.Repeat("a", 300) },
		"no entity id":     func(b map[string]any) { delete(b, "client_id") },
	} {
		bad := map[string]any{}
		for k, v := range body {
			bad[k] = v
		}
		mod(bad)
		if r := f.do(t, f.root, "PUT", "/tenants/acme/identity-providers/other", bad); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}
	// The key of a SAML provider cannot be a name that the system uses.
	f.expectError(t, 400, "invalid_request", f.root, "PUT", "/tenants/acme/identity-providers/google", body)
	// A pasted document has no address to test.
	f.expectError(t, 400, "invalid_request", f.root, "POST", base+"/test", nil)

	// An address: fetched at the save, and tested on request.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			http.Error(w, "no", 500)
			return
		}
		_, _ = io.WriteString(w, i.MetadataXML())
	}))
	t.Cleanup(srv.Close)
	url := map[string]any{"type": "saml", "enabled": true, "client_id": "https://id.example.com/sp", "metadata_url": srv.URL + "/m"}
	r := f.expect(t, 200, f.root, "PUT", "/tenants/acme/identity-providers/fetched", url)
	if r.body["metadata_url"] != srv.URL+"/m" {
		t.Errorf("address: %s", r.raw)
	}
	if r := f.expect(t, 200, f.root, "POST", "/tenants/acme/identity-providers/fetched/test", nil); r.body["ok"] != true || r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("test: %s", r.raw)
	}
	if _, err := f.pool.Exec(context.Background(), `UPDATE identity_providers SET saml_metadata_url = $1 WHERE provider = 'fetched'`, srv.URL+"/broken"); err != nil {
		t.Fatal(err)
	}
	if r := f.expect(t, 200, f.root, "POST", "/tenants/acme/identity-providers/fetched/test", nil); r.body["ok"] != false || r.body["error"] != "bad_response" || strings.Contains(r.raw, "127.0.0.1") {
		t.Errorf("broken address: %s", r.raw)
	}
	f.expectError(t, 403, "insufficient_permission", f.readonly, "POST", "/tenants/acme/identity-providers/fetched/test", nil)
	// An address that does not answer is refused at the save, with a class.
	url["metadata_url"] = srv.URL + "/broken"
	if r := f.do(t, f.root, "PUT", "/tenants/acme/identity-providers/broken", url); r.status != 400 || strings.Contains(r.raw, "127.0.0.1") {
		t.Errorf("save of a broken address: %d %s", r.status, r.raw)
	}
	events := f.expect(t, 200, f.root, "GET", "/tenants/acme/audit-events?action=idp.update", nil)
	if strings.Contains(events.raw, "BEGIN") || strings.Contains(events.raw, "metadata_xml") || !strings.Contains(events.raw, `"type":"saml"`) && !strings.Contains(events.raw, `"kind":"saml"`) {
		t.Errorf("audit: %s", events.raw)
	}
}
