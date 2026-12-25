package api_test

import (
	"strings"
	"testing"
	"time"
)

func samlBody(id string) map[string]any {
	return map[string]any{
		"id": id, "name": "Wiki", "entity_id": "https://wiki.example.com/sp",
		"acs_urls": []string{"https://wiki.example.com/acs"}, "default_acs": "https://wiki.example.com/acs",
		"name_id_format": "emailAddress", "sign": "both",
		"attributes": []map[string]any{{"source": "email", "name": "mail"}},
	}
}

func TestSAMLClientsAndKeys(t *testing.T) {
	f := newFixture(t)
	const base = "/tenants/acme/saml-clients"
	f.expectError(t, 403, "insufficient_permission", f.readonly, "GET", base, nil)
	f.expectError(t, 401, "invalid_token", f.globex, "GET", base, nil)
	f.expectError(t, 404, "not_found", f.system, "GET", "/tenants/system/saml-clients", nil)
	f.expectError(t, 400, "invalid_request", f.root, "POST", base, map[string]any{"id": "bad", "entity_id": "https://x.example.com", "acs_urls": []string{"http://x.example.com/acs"}, "default_acs": "http://x.example.com/acs"})

	made := f.expect(t, 201, f.root, "POST", base, samlBody("wiki")).body
	if made["idp_sso_url"] != publicURL+"/t/acme/saml/wiki/sso" || made["idp_entity_id"] != publicURL+"/t/acme/saml/metadata" ||
		made["idp_metadata_url"] != publicURL+"/t/acme/saml/wiki/idp-metadata" || made["session_seconds"] != float64(28800) {
		t.Fatalf("%v", made)
	}
	f.expectError(t, 409, "conflict", f.root, "POST", base, samlBody("wiki"))
	// A SAML client is not an OAuth client: the generic routes do not change it.
	f.expectError(t, 404, "not_found", f.root, "PUT", "/tenants/acme/clients/wiki", map[string]any{"grants": []string{"client_credentials"}})
	f.expectError(t, 404, "not_found", f.root, "DELETE", "/tenants/acme/clients/wiki", nil)
	f.expectError(t, 404, "not_found", f.root, "POST", "/tenants/acme/clients/wiki/secrets", nil)
	list := f.expect(t, 200, f.root, "GET", "/tenants/acme/clients", nil).body["items"].([]any)
	var kinds []string
	for _, c := range list {
		if c.(map[string]any)["id"] == "wiki" {
			kinds = append(kinds, c.(map[string]any)["kind"].(string))
		}
	}
	if len(kinds) != 1 || kinds[0] != "saml" {
		t.Errorf("%v", kinds)
	}
	put := samlBody("wiki")
	delete(put, "id")
	put["acs_urls"] = []string{"https://wiki.example.com/acs", "https://wiki.example.com/acs2"}
	f.expect(t, 200, f.root, "PUT", base+"/wiki", put)
	f.expectError(t, 404, "not_found", f.root, "GET", base+"/ghost", nil)

	// Metadata: pasted, and not together with by-hand fields.
	f.expectError(t, 400, "invalid_request", f.root, "POST", base, map[string]any{"id": "m", "metadata_xml": "<x/>"})
	f.expectError(t, 400, "invalid_request", f.root, "POST", base, map[string]any{"id": "m", "metadata_xml": "<x/>", "entity_id": "https://a.example.com"})

	// The signing key is made with the first client.
	keys := f.expect(t, 200, f.root, "GET", "/tenants/acme/saml-signing-keys", nil).body["items"].([]any)
	if len(keys) != 1 || keys[0].(map[string]any)["state"] != "active" || !strings.HasPrefix(keys[0].(map[string]any)["certificate"].(string), "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("%v", keys)
	}
	f.expectError(t, 403, "insufficient_permission", f.limited, "GET", "/tenants/acme/saml-signing-keys", nil)
	f.expectError(t, 404, "not_found", f.root, "POST", "/tenants/acme/saml-signing-keys/activate", nil)
	f.expect(t, 201, f.root, "POST", "/tenants/acme/saml-signing-keys/prepare", map[string]any{"publish_days": 3})
	f.expectError(t, 409, "conflict", f.root, "POST", "/tenants/acme/saml-signing-keys/prepare", map[string]any{})
	f.expectError(t, 400, "invalid_request", f.root, "POST", "/tenants/acme/saml-signing-keys/activate", nil)
	if _, err := f.pool.Exec(ctx, `UPDATE saml_signing_keys SET created_at = $1 WHERE state = 'prepared'`, time.Now().Add(-4*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.expect(t, 204, f.root, "POST", "/tenants/acme/saml-signing-keys/activate", nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", "/tenants/acme/saml-signing-keys/prepared", nil)

	f.expect(t, 204, f.root, "DELETE", base+"/wiki", nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", base+"/wiki", nil)
	var actions []string
	for _, e := range f.events(t, "acme") {
		if strings.HasPrefix(e.Action, "saml_") {
			actions = append(actions, e.Action)
		}
	}
	if got := strings.Join(actions, " "); !strings.Contains(got, "saml_client.create") || !strings.Contains(got, "saml_key.activate") || !strings.Contains(got, "saml_client.delete") {
		t.Errorf("%s", got)
	}
}

func TestSAMLClientsPagingCertificatesAndLimits(t *testing.T) {
	f := newFixture(t)
	const base = "/tenants/acme/saml-clients"
	f.expect(t, 201, f.root, "POST", base, samlBody("a"))
	pem := f.expect(t, 200, f.root, "GET", "/tenants/acme/saml-signing-keys", nil).body["items"].([]any)[0].(map[string]any)["certificate"].(string)
	b := samlBody("b")
	b["entity_id"] = "https://b.example.com/sp"
	b["acs_urls"] = []string{"https://b.example.com/acs"}
	b["default_acs"] = "https://b.example.com/acs"
	b["certificates"] = []string{pem}
	b["require_signed_requests"] = true
	made := f.expect(t, 201, f.root, "POST", base, b).body
	if certs, _ := made["certificates"].([]any); len(certs) != 1 || certs[0] != pem {
		t.Errorf("certificates %v", made["certificates"])
	}
	for _, bad := range []string{"hello", pem + "junk", strings.ReplaceAll(pem, "CERTIFICATE", "PUBLIC KEY")} {
		c := samlBody("c")
		c["entity_id"] = "https://c.example.com/sp"
		c["acs_urls"] = []string{"https://c.example.com/acs"}
		c["default_acs"] = "https://c.example.com/acs"
		c["certificates"] = []string{bad}
		f.expectError(t, 400, "invalid_request", f.root, "POST", base, c)
	}
	first := f.expect(t, 200, f.root, "GET", base+"?limit=1", nil).body
	items := first["items"].([]any)
	next, _ := first["next"].(string)
	if len(items) != 1 || next == "" {
		t.Fatalf("%v", first)
	}
	second := f.expect(t, 200, f.root, "GET", base+"?limit=1&after="+next, nil).body["items"].([]any)
	if len(second) != 1 || second[0].(map[string]any)["id"] == items[0].(map[string]any)["id"] {
		t.Errorf("%v", second)
	}
	f.expectError(t, 400, "invalid_request", f.root, "GET", base+"?limit=0", nil)
}
