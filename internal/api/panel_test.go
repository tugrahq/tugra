package api_test

import (
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/declarative"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/token"
)

// userToken signs in a new user of the realm with the roles and returns a
// management token of their session, and the id of the user.
func userToken(t *testing.T, f fixture, realm, email string, roles ...string) (bearer string, user directory.User) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	box, err := encrypt.New(make([]byte, 32))
	must(err)
	user, err = directory.CreateUser(ctx, f.pool, realm, directory.NewUser{Profile: directory.Profile{Email: email}, Password: "correct horse battery"})
	must(err)
	for _, role := range roles {
		must(directory.AssignRole(ctx, f.pool, realm, user.ID, role))
	}
	client := directory.Client{ID: "panel", Grants: []string{directory.GrantDirectSignIn}, ManagementAPI: true}
	if err := directory.CreateClient(ctx, f.pool, realm, client); err != nil {
		must(err)
	}
	client, err = directory.GetClient(ctx, f.pool, realm, "panel")
	must(err)
	issuer := publicURL + "/t/" + realm
	if realm == directory.SystemTenant {
		issuer = publicURL + "/system"
	}
	tokens, err := session.NewService(f.pool, box, f.issuer).Start(ctx, realm, issuer, user, client, "tugra")
	must(err)
	return tokens.Access, user
}

func TestMe(t *testing.T) {
	f := newFixture(t)
	tenantUser, user := userToken(t, f, "acme", "ann@acme.example", "limited-role")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(directory.CreateRole(ctx, f.pool, directory.SystemTenant, directory.Role{ID: "ops", Permissions: []string{"tugra:users:read"}}))
	admin, adminUser := userToken(t, f, directory.SystemTenant, "root@system.example", "ops")

	perms := func(r reply) []string {
		var out []string
		for _, p := range r.body["permissions"].([]any) {
			out = append(out, p.(string))
		}
		return out
	}

	t.Run("tenant client", func(t *testing.T) {
		r := f.expect(t, 200, f.readonly, "GET", "/me", nil)
		if r.body["realm"] != "acme" || r.body["subject"] != "readonly" || r.body["type"] != "client" || r.body["system"] != false {
			t.Errorf("answer %s", r.raw)
		}
		if got := perms(r); !slices.Equal(got, []string{"tugra:users:read"}) {
			t.Errorf("permissions %v", got)
		}
		if r.header.Get("Cache-Control") != "no-store" {
			t.Error("the answer can be cached")
		}
	})
	t.Run("tenant user", func(t *testing.T) {
		r := f.expect(t, 200, tenantUser, "GET", "/me", nil)
		if r.body["realm"] != "acme" || r.body["subject"] != user.Subject() || r.body["type"] != "user" || r.body["system"] != false {
			t.Errorf("answer %s", r.raw)
		}
		want := []string{"tugra:clients:read", "tugra:clients:write", "tugra:roles:read", "tugra:roles:write", "tugra:users:read", "tugra:users:write"}
		if got := perms(r); !slices.Equal(got, want) {
			t.Errorf("permissions %v, want %v", got, want)
		}
	})
	t.Run("system client holds all", func(t *testing.T) {
		r := f.expect(t, 200, f.system, "GET", "/me", nil)
		if r.body["realm"] != "system" || r.body["type"] != "client" || r.body["system"] != true {
			t.Errorf("answer %s", r.raw)
		}
		if got := perms(r); len(got) != len(directory.ManagementPermissions) {
			t.Errorf("permissions %v", got)
		}
	})
	t.Run("system administrator", func(t *testing.T) {
		r := f.expect(t, 200, admin, "GET", "/me", nil)
		if r.body["subject"] != adminUser.Subject() || r.body["type"] != "user" || r.body["system"] != true {
			t.Errorf("answer %s", r.raw)
		}
	})
	t.Run("a caller with no permission still reads itself", func(t *testing.T) {
		must(directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "nothing"}))
		must(directory.CreateClient(ctx, f.pool, "acme", directory.Client{ID: "bare", Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))
		r := f.expect(t, 200, f.token(t, "acme", "bare"), "GET", "/me", nil)
		if got := perms(r); len(got) != 0 {
			t.Errorf("permissions %v", got)
		}
		if !strings.Contains(r.raw, `"permissions":[]`) {
			t.Errorf("no empty list: %s", r.raw)
		}
	})
	t.Run("permissions come from the database, not the token", func(t *testing.T) {
		must(directory.RemoveClientRole(ctx, f.pool, "acme", "readonly", "readonly-role"))
		if got := perms(f.expect(t, 200, f.readonly, "GET", "/me", nil)); len(got) != 0 {
			t.Errorf("the token still gives %v", got)
		}
		must(directory.AssignClientRole(ctx, f.pool, "acme", "readonly", "limited-role"))
		if got := perms(f.expect(t, 200, f.readonly, "GET", "/me", nil)); !slices.Contains(got, "tugra:roles:write") {
			t.Errorf("a new role is not seen: %v", got)
		}
	})
	t.Run("a caller that lost access", func(t *testing.T) {
		f.expect(t, 200, f.system, "PUT", "/tenants/acme/clients/bare", map[string]any{"grants": []string{"client_credentials"}, "management_api": true, "disabled": true, "redirect_uris": []string{}, "post_logout_redirect_uris": []string{}, "scopes": []string{}})
		f.expectError(t, 401, "invalid_token", f.token(t, "acme", "bare"), "GET", "/me", nil)
		f.expect(t, 204, f.system, "PUT", "/tenants/acme/users/"+user.Subject()+"/state", map[string]any{"state": "suspended"})
		f.expectError(t, 401, "invalid_token", tenantUser, "GET", "/me", nil)
	})
	t.Run("not a token of the management API", func(t *testing.T) {
		f.expectError(t, 401, "invalid_token", "", "GET", "/me", nil)
		f.expectError(t, 401, "invalid_token", "garbage", "GET", "/me", nil)
		own, err := f.issuer.Access(ctx, "acme", publicURL+"/t/acme", token.Access{Subject: "root", Audience: "root", ClientID: "root"})
		must(err)
		f.expectError(t, 401, "invalid_token", own, "GET", "/me", nil)
	})
	t.Run("a token of a realm that does not exist", func(t *testing.T) {
		// Signed with a real key, but for an issuer that names no tenant.
		for _, issuer := range []string{publicURL + "/t/nobody", publicURL + "/t/system", publicURL + "/t/", publicURL + "/other", "x"} {
			forged, err := f.issuer.Access(ctx, "acme", issuer, token.Access{Subject: "root", Audience: "tugra", ClientID: "root"})
			must(err)
			f.expectError(t, 401, "invalid_token", forged, "GET", "/me", nil)
		}
		// The issuer of another tenant needs that tenant's key.
		forged, err := f.issuer.Access(ctx, "acme", publicURL+"/t/globex", token.Access{Subject: "globex-admin", Audience: "tugra", ClientID: "globex-admin"})
		must(err)
		f.expectError(t, 401, "invalid_token", forged, "GET", "/me", nil)
		forged, err = f.issuer.Access(ctx, "acme", publicURL+"/system", token.Access{Subject: "automation", Audience: "tugra", ClientID: "automation"})
		must(err)
		f.expectError(t, 401, "invalid_token", forged, "GET", "/me", nil)
	})
	t.Run("nothing about others", func(t *testing.T) {
		r := f.expect(t, 200, f.globex, "GET", "/me", nil)
		if r.body["realm"] != "globex" || strings.Contains(r.raw, "acme") || strings.Contains(r.raw, "root") {
			t.Errorf("answer %s", r.raw)
		}
		for _, method := range []string{"POST", "PUT", "DELETE"} {
			if r := f.do(t, f.root, method, "/me", nil); r.status != 405 {
				t.Errorf("%s /me: %d", method, r.status)
			}
		}
	})
}

func TestSearchUsers(t *testing.T) {
	f := newFixture(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	add := func(tenant string, p directory.Profile) directory.User {
		t.Helper()
		u, err := directory.CreateUser(ctx, f.pool, tenant, directory.NewUser{Profile: p, Password: "correct horse battery"})
		must(err)
		return u
	}
	ada := add("acme", directory.Profile{Email: "ada@acme.example", Username: "countess", Name: "Ada Lovelace"})
	bob := add("acme", directory.Profile{Email: "bob@acme.example", Username: "builder", Name: "Robert 100%_Done"})
	cy := add("acme", directory.Profile{Username: "cy", Name: "Cy Young"})
	gone := add("acme", directory.Profile{Email: "ada-deleted@acme.example", Name: "Ada Gone"})
	f.expect(t, 204, f.system, "DELETE", "/tenants/acme/users/"+gone.Subject(), nil)
	add("globex", directory.Profile{Email: "ada@globex.example", Name: "Ada Other"})

	search := func(bearer, tenant, q string, extra ...string) reply {
		t.Helper()
		path := "/tenants/" + tenant + "/users?q=" + url.QueryEscape(q)
		for _, e := range extra {
			path += "&" + e
		}
		return f.expect(t, 200, bearer, "GET", path, nil)
	}
	emails := func(r reply) []string {
		out := []string{}
		for _, u := range items(r) {
			out = append(out, u["id"].(string))
		}
		slices.Sort(out)
		return out
	}
	want := func(r reply, users ...directory.User) {
		t.Helper()
		var ids []string
		for _, u := range users {
			ids = append(ids, u.Subject())
		}
		slices.Sort(ids)
		if got := emails(r); !slices.Equal(got, ids) {
			t.Errorf("found %v, want %v", got, ids)
		}
	}

	// Each field, in any case, as a part of the text.
	want(search(f.readonly, "acme", "ADA@ACME"), ada)
	want(search(f.readonly, "acme", "countess"), ada)
	want(search(f.readonly, "acme", "COUNT"), ada)
	want(search(f.readonly, "acme", "lovelace"), ada)
	want(search(f.readonly, "acme", "builder"), bob)
	want(search(f.readonly, "acme", "cy young"), cy)
	want(search(f.readonly, "acme", "  cy  "), cy)
	want(search(f.readonly, "acme", "@acme.example"), ada, bob)
	want(search(f.readonly, "acme", "nobody-has-this"))
	// An empty text is no search.
	want(search(f.readonly, "acme", ""), ada, bob, cy)
	// Wildcard characters are text.
	want(search(f.readonly, "acme", "%"), bob)
	want(search(f.readonly, "acme", "_"), bob)
	want(search(f.readonly, "acme", "100%_"), bob)
	want(search(f.readonly, "acme", "a%e"))
	want(search(f.readonly, "acme", "a_a"))
	want(search(f.readonly, "acme", `\`))
	want(search(f.readonly, "acme", "' OR 1=1 --"))
	// A deleted user is never found, by any part of what they were.
	want(search(f.readonly, "acme", "Ada Gone"))
	want(search(f.readonly, "acme", "ada-deleted"))
	// Another tenant stays out, for the tenant itself and for the system.
	want(search(f.readonly, "acme", "globex"))
	if r := search(f.system, "globex", "ada"); len(items(r)) != 1 || items(r)[0]["email"] != "ada@globex.example" {
		t.Errorf("globex: %s", r.raw)
	}
	f.expectError(t, 401, "invalid_token", f.globex, "GET", "/tenants/acme/users?q=ada", nil)
	// The answer has the same shape as the list.
	r := search(f.readonly, "acme", "ada")
	for _, key := range []string{"id", "email", "username", "name", "state", "email_verified", "mfa_enabled", "metadata"} {
		if _, ok := items(r)[0][key]; !ok {
			t.Errorf("no %s in %s", key, r.raw)
		}
	}
	if strings.Contains(r.raw, "password") {
		t.Error("a password is in the answer")
	}

	// Permission: reading users.
	must(directory.CreateClient(ctx, f.pool, "acme", directory.Client{ID: "bare", Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))
	f.expectError(t, 403, "insufficient_permission", f.token(t, "acme", "bare"), "GET", "/tenants/acme/users?q=ada", nil)

	// Invalid text.
	for _, q := range []string{strings.Repeat("a", 101), "a\x00b", "a\nb", "\xff"} {
		f.expectError(t, 400, "invalid_request", f.readonly, "GET", "/tenants/acme/users?q="+url.QueryEscape(q), nil)
	}
	search(f.readonly, "acme", strings.Repeat("é", 100))

	// Paging.
	for i := range 5 {
		add("acme", directory.Profile{Email: fmt.Sprintf("page%d@acme.example", i)})
	}
	var seen []string
	after := ""
	for range 10 {
		r := search(f.readonly, "acme", "page", "limit=2", "after="+url.QueryEscape(after))
		for _, u := range items(r) {
			seen = append(seen, u["email"].(string))
		}
		next, _ := r.body["next"].(string)
		if next == "" {
			break
		}
		if len(items(r)) != 2 {
			t.Fatalf("a page with a next has %d items", len(items(r)))
		}
		after = next
	}
	slices.Sort(seen)
	if len(seen) != 5 || slices.Compact(slices.Clone(seen))[4] != "page4@acme.example" || len(slices.Compact(slices.Clone(seen))) != 5 {
		t.Errorf("paging gave %v", seen)
	}
}

func TestLockedFlag(t *testing.T) {
	f := newFixture(t)
	apply := func(yaml string) {
		t.Helper()
		file, err := declarative.Parse([]byte(yaml), declarative.Env{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := declarative.Apply(ctx, f.pool, file, f.mail, f.idps, nil, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
	}
	const withFile = `version: 1
tenants:
  - id: acme
    adopt: true
    permissions: [ledger:read]
    roles:
      - id: ledger
        name: Ledger
        permissions: [ledger:read]
    clients:
      - id: ledgerapp
        name: Ledger app
        secret: ` + "SECRET-locked-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" + `
        grants: [client_credentials]
  - id: filed
    name: Filed
`
	apply(withFile)
	f.expect(t, 201, f.root, "POST", "/tenants/acme/roles", map[string]any{"id": "mine", "permissions": []string{}})
	f.expect(t, 201, f.root, "POST", "/tenants/acme/permissions", map[string]any{"name": "mine:read"})

	locked := func(r reply) bool { return r.body["locked"] == true }
	byID := func(r reply, key, id string) map[string]any {
		t.Helper()
		for _, item := range items(r) {
			if item[key] == id {
				return item
			}
		}
		t.Fatalf("no %s in %s", id, r.raw)
		return nil
	}
	check := func(label string, r reply, key, id string, want bool) {
		t.Helper()
		if got := byID(r, key, id)["locked"]; got != want {
			t.Errorf("%s %s: locked %v, want %v", label, id, got, want)
		}
	}

	roles := f.expect(t, 200, f.root, "GET", "/tenants/acme/roles", nil)
	check("roles", roles, "id", "ledger", true)
	check("roles", roles, "id", "mine", false)
	check("roles", roles, "id", "root-role", false)
	permissions := f.expect(t, 200, f.root, "GET", "/tenants/acme/permissions", nil)
	check("permissions", permissions, "name", "ledger:read", true)
	check("permissions", permissions, "name", "mine:read", false)
	clients := f.expect(t, 200, f.root, "GET", "/tenants/acme/clients", nil)
	check("clients", clients, "id", "ledgerapp", true)
	check("clients", clients, "id", "root", false)
	tenants := f.expect(t, 200, f.system, "GET", "/tenants", nil)
	check("tenants", tenants, "id", "acme", true)
	check("tenants", tenants, "id", "filed", true)
	check("tenants", tenants, "id", "globex", false)

	// One object of each kind, as the answers of a single read.
	for path, want := range map[string]bool{
		"/tenants/acme": true, "/tenants/globex": false, "/tenants/system": false,
		"/tenants/acme/settings": true, "/tenants/globex/settings": false, "/tenants/system/settings": false,
		"/tenants/acme/roles/ledger": true, "/tenants/acme/roles/mine": false,
		"/tenants/acme/clients/ledgerapp": true, "/tenants/acme/clients/root": false,
	} {
		if got := locked(f.expect(t, 200, f.system, "GET", path, nil)); got != want {
			t.Errorf("GET %s: locked %v, want %v", path, got, want)
		}
	}

	// What the flag says is what a change does.
	f.expectError(t, 409, "managed_by_configuration", f.root, "DELETE", "/tenants/acme/roles/ledger", nil)
	f.expect(t, 204, f.root, "DELETE", "/tenants/acme/roles/mine", nil)

	// The system realm is owned through its settings.
	apply(withFile + "system:\n  settings:\n    mfa: optional\n")
	if r := f.expect(t, 200, f.system, "GET", "/tenants/system/settings", nil); !locked(r) {
		t.Errorf("system settings: %s", r.raw)
	}
	if r := f.expect(t, 200, f.system, "GET", "/tenants/system", nil); locked(r) {
		t.Errorf("the file owns the settings of the system realm, not the realm: %s", r.raw)
	}

	// An object that left the file is not locked any more.
	apply(`version: 1
tenants:
  - id: acme
    adopt: true
`)
	roles = f.expect(t, 200, f.root, "GET", "/tenants/acme/roles", nil)
	check("roles after", roles, "id", "ledger", false)
	check("permissions after", f.expect(t, 200, f.root, "GET", "/tenants/acme/permissions", nil), "name", "ledger:read", false)
	check("clients after", f.expect(t, 200, f.root, "GET", "/tenants/acme/clients", nil), "id", "ledgerapp", false)
	check("tenants after", f.expect(t, 200, f.system, "GET", "/tenants", nil), "id", "filed", false)
	if locked(f.expect(t, 200, f.root, "GET", "/tenants/acme/roles/ledger", nil)) || locked(f.expect(t, 200, f.root, "GET", "/tenants/acme/clients/ledgerapp", nil)) {
		t.Error("an object that left the file is locked")
	}
	f.expect(t, 204, f.root, "DELETE", "/tenants/acme/roles/ledger", nil)

	// The settings that the API returned can be sent back, with the flag, which is ignored.
	read := f.expect(t, 200, f.globex, "GET", "/tenants/globex/settings", nil)
	read.body["locked"] = true
	if r := f.expect(t, 200, f.globex, "PUT", "/tenants/globex/settings", read.body); r.body["locked"] != false {
		t.Errorf("the flag came from the request: %s", r.raw)
	}
}
