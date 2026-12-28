package api_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/api"
	"github.com/tugrahq/tugra/internal/directory"
)

// The settings of email delivery and of sign-in sources decide where passwords
// and reset links go and who answers for a sign-in, so changing them needs every
// tugra: permission.
func TestSourceSettingsNeedEveryManagementPermission(t *testing.T) {
	f := newFixture(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// All permissions but one.
	short := directory.ManagementPermissions[1:]
	for id, permissions := range map[string][]string{"almost": short, "full": directory.ManagementPermissions} {
		must(directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: id, Permissions: permissions}))
		must(directory.CreateClient(ctx, f.pool, "acme", directory.Client{ID: id, Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))
		must(directory.AssignClientRole(ctx, f.pool, "acme", id, id))
	}
	almost, full := f.token(t, "acme", "almost"), f.token(t, "acme", "full")

	const tenant = "/tenants/acme"
	writes := []struct {
		method, path string
		body         any
		ok           int
	}{
		{"PUT", tenant + "/smtp", smtpSettings("smtp.example.com", 587), 200},
		{"DELETE", tenant + "/smtp", nil, 204},
		{"PUT", tenant + "/identity-providers/corp", entra("secret-value"), 200},
		{"DELETE", tenant + "/identity-providers/corp", nil, 204},
		{"PUT", tenant + "/ldap", map[string]any{"url": "ldaps://ldap.example.com", "bind_dn": "cn=svc,dc=example,dc=com", "bind_password": "bind-secret-value", "user_base": "dc=example,dc=com", "user_filter": "(mail={login})"}, 200},
		{"DELETE", tenant + "/ldap", nil, 204},
	}
	for _, w := range writes {
		f.expectError(t, 403, "escalation", almost, w.method, w.path, w.body)
		f.expect(t, w.ok, full, w.method, w.path, w.body)
	}
	events := f.expect(t, 200, f.root, "GET", tenant+"/audit-events?action=ldap.update", nil)
	if !strings.Contains(events.raw, `"outcome":"denied"`) {
		t.Errorf("no refusal in the audit log: %s", events.raw)
	}
	for bearer, want := range map[string]bool{almost: false, full: true, f.root: true} {
		if r := f.expect(t, 200, bearer, "GET", "/me", nil); r.body["every_permission"] != want {
			t.Errorf("every_permission: %s", r.raw)
		}
	}
}

// Every route that changes such a setting asks for it, also one added later.
func TestEveryRouteOfASourceSettingAsksForFullRights(t *testing.T) {
	raw, err := api.OpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			Tags        []string `json:"tags"`
			Description string   `json:"description"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	found := 0
	for path, ops := range doc.Paths {
		for method, op := range ops {
			switch op.Tags[0] {
			case "SMTP", "LDAP", "Identity providers":
			default:
				continue
			}
			if method != "put" && method != "delete" {
				continue
			}
			found++
			if !strings.Contains(op.Description, "every `tugra:` permission") {
				t.Errorf("%s %s does not ask for every permission", method, path)
			}
		}
	}
	if found != 6 {
		t.Errorf("%d routes", found)
	}
}
