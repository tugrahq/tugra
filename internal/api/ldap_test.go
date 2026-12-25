package api_test

import (
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/ldapauth/ldaptest"
)

const ldapBindSecret = "ldap-bind-secret-that-must-not-leak"

func ldapBody(s *ldaptest.Server, password string) map[string]any {
	body := map[string]any{
		"enabled": true, "url": s.URL(), "ca_cert": s.CA(), "bind_dn": "cn=svc,dc=example,dc=com",
		"user_base": "ou=people,dc=example,dc=com", "user_filter": "(&(objectClass=person)(mail={login}))",
	}
	if password != "" {
		body["bind_password"] = password
	}
	return body
}

func TestLDAPSettings(t *testing.T) {
	f := newFixture(t)
	const base = "/tenants/acme/ldap"
	srv := ldaptest.New(t, ldaptest.LDAPS)
	srv.Add("cn=svc,dc=example,dc=com", ldapBindSecret, nil)
	srv.Add("uid=lin,ou=people,dc=example,dc=com", "lin-pass", map[string][]string{
		"mail": {"lin@acme.com"}, "entryUUID": {"u-1"}, "objectClass": {"person"}})

	f.expectError(t, 404, "not_found", f.root, "GET", base, nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", base+"x", nil)
	f.expectError(t, 403, "insufficient_permission", f.limited, "GET", base, nil)
	f.expectError(t, 403, "insufficient_permission", f.readonly, "PUT", base, ldapBody(srv, ldapBindSecret))
	f.expectError(t, 401, "invalid_token", f.globex, "GET", base, nil)
	f.expectError(t, 404, "not_found", f.system, "GET", "/tenants/system/ldap", nil)

	// A password is needed the first time.
	f.expectError(t, 400, "invalid_request", f.root, "PUT", base, ldapBody(srv, ""))
	put := f.expect(t, 200, f.root, "PUT", base, ldapBody(srv, ldapBindSecret))
	got := f.expect(t, 200, f.root, "GET", base, nil)
	for _, r := range []reply{put, got} {
		if r.body["enabled"] != true || r.body["bind_password_set"] != true || r.body["mail_attribute"] != "mail" ||
			r.body["subject_attribute"] != "entryUUID" || r.body["timeout_seconds"] != float64(5) || strings.Contains(r.raw, ldapBindSecret) {
			t.Fatalf("%s", r.raw)
		}
		if r.header.Get("Cache-Control") != "no-store" {
			t.Errorf("Cache-Control %q", r.header.Get("Cache-Control"))
		}
	}
	// The password is at rest encrypted, and the audit log has no secret, DN or address.
	var stored []byte
	if err := f.pool.QueryRow(ctx, "SELECT bind_password FROM ldap_settings WHERE tenant_id = 'acme'").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), ldapBindSecret) {
		t.Fatal("the password is stored in plain text")
	}

	// Left out, the password stays; a change of the bind DN or the URL needs a new one.
	again := ldapBody(srv, "")
	again["timeout_seconds"] = 7
	if r := f.expect(t, 200, f.root, "PUT", base, again); r.body["bind_password_set"] != true || r.body["timeout_seconds"] != float64(7) {
		t.Fatalf("%s", r.raw)
	}
	again["bind_dn"] = "cn=other,dc=example,dc=com"
	f.expectError(t, 400, "invalid_request", f.root, "PUT", base, again)

	// Invalid values.
	for name, edit := range map[string]func(map[string]any){
		"http url":      func(b map[string]any) { b["url"] = "http://ldap.example.com" },
		"filter":        func(b map[string]any) { b["user_filter"] = "(mail=*)" },
		"bad ca":        func(b map[string]any) { b["ca_cert"] = "nope" },
		"timeout":       func(b map[string]any) { b["timeout_seconds"] = 99 },
		"unknown field": func(b map[string]any) { b["bind_passwrd"] = "x" },
		"unknown role":  func(b map[string]any) { b["default_roles"] = []string{"nobody"} },
	} {
		b := ldapBody(srv, ldapBindSecret)
		edit(b)
		if r := f.do(t, f.root, "PUT", base, b); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}

	// The test endpoint answers with a class and nothing else.
	r := f.expect(t, 200, f.root, "POST", base+"/test", map[string]any{})
	if r.body["ok"] != true || len(r.body) != 1 {
		t.Fatalf("test: %s", r.raw)
	}
	if r := f.expect(t, 200, f.root, "POST", base+"/test", map[string]any{"login": "lin@acme.com"}); r.body["ok"] != true {
		t.Fatalf("test with login: %s", r.raw)
	}
	if r := f.expect(t, 200, f.root, "POST", base+"/test", map[string]any{"login": "x@acme.com"}); r.body["ok"] != false || r.body["error"] != "not_found" {
		t.Fatalf("test with unknown login: %s", r.raw)
	}
	f.expectError(t, 403, "insufficient_permission", f.readonly, "POST", base+"/test", map[string]any{})
	f.expectError(t, 400, "invalid_request", f.root, "POST", base+"/test", map[string]any{"login": strings.Repeat("a", 321)})
	f.expectError(t, 400, "invalid_request", f.root, "POST", base+"/test", map[string]any{"login": "a\nb"})
	for _, b := range srv.Binds() {
		if b.DN != "cn=svc,dc=example,dc=com" {
			t.Fatalf("the test bound as %s", b.DN)
		}
	}

	// A server that is gone is a class, not a message.
	srv2 := ldaptest.New(t, ldaptest.LDAPS)
	srv2.Add("cn=svc,dc=example,dc=com", ldapBindSecret, nil)
	broken := ldapBody(srv2, ldapBindSecret)
	f.expect(t, 200, f.root, "PUT", base, broken)
	srv2.Hang()
	broken["timeout_seconds"] = 1
	f.expect(t, 200, f.root, "PUT", base, broken)
	if r := f.expect(t, 200, f.root, "POST", base+"/test", map[string]any{}); r.body["ok"] != false || r.body["error"] != "timeout" || strings.Contains(r.raw, "127.0.0.1") {
		t.Fatalf("hanging server: %s", r.raw)
	}

	dump := f.auditDump(t)
	for _, secret := range []string{ldapBindSecret, "cn=svc", "127.0.0.1", "lin@acme.com", "ou=people"} {
		if strings.Contains(dump, secret) {
			t.Errorf("the audit log holds %q", secret)
		}
	}
	if !strings.Contains(dump, "ldap.update") || !strings.Contains(dump, "ldap.test") {
		t.Errorf("audit events missing: %s", dump)
	}

	f.expect(t, 204, f.root, "DELETE", base, nil)
	f.expectError(t, 404, "not_found", f.root, "GET", base, nil)
}

// A server in a private or loopback network is not reached unless the operator
// allows it.
func TestLDAPSettingsRefuseABlockedHost(t *testing.T) {
	f := newFixture(t)
	body := ldapBody(ldaptest.New(t, ldaptest.LDAPS), ldapBindSecret)
	body["url"] = "ldaps://ldap.example.com:9999"
	// The fixture allows loopback only, and the port 9999 is not 636.
	if r := f.do(t, f.root, "PUT", "/tenants/acme/ldap", body); r.status != 400 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
}

func TestLDAPLinkByEmailAndRolesNeedThePermissionsOfTheCaller(t *testing.T) {
	f := newFixture(t)
	const base = "/tenants/acme/ldap"
	srv := ldaptest.New(t, ldaptest.LDAPS)
	srv.Add("cn=svc,dc=example,dc=com", ldapBindSecret, nil)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "settings-role", Permissions: []string{"tugra:settings:read", "tugra:settings:write"}}))
	must(directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "operator", Permissions: []string{"tugra:users:write"}}))
	must(directory.CreateClient(ctx, f.pool, "acme", directory.Client{ID: "settings-admin", Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))
	must(directory.AssignClientRole(ctx, f.pool, "acme", "settings-admin", "settings-role"))
	settings := f.token(t, "acme", "settings-admin")

	body := ldapBody(srv, ldapBindSecret)
	body["link_by_email"] = true
	f.expectError(t, 400, "invalid_request", f.root, "PUT", base, body) // no domains
	body["allowed_domains"] = []string{"acme.example"}
	f.expectError(t, 403, "escalation", settings, "PUT", base, body)
	if r := f.expect(t, 200, f.root, "PUT", base, body); r.body["link_by_email"] != true {
		t.Fatalf("%s", r.raw)
	}
	// With it on, the caller cannot keep it on, but can turn it off.
	f.expectError(t, 403, "escalation", settings, "PUT", base, body)
	delete(body, "link_by_email")
	f.expect(t, 200, settings, "PUT", base, body)

	// Default roles: the caller has to be allowed to assign each.
	body["default_roles"] = []string{"operator"}
	f.expectError(t, 403, "escalation", settings, "PUT", base, body)
	f.expect(t, 200, f.root, "PUT", base, body)
	body["default_roles"] = []string{"nobody"}
	f.expectError(t, 400, "invalid_request", f.root, "PUT", base, body)
}
