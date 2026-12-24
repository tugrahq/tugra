package api_test

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"
)

func TestClientBackchannelLogoutSettings(t *testing.T) {
	f := newFixture(t)
	acme := "/tenants/acme"
	code := []string{"authorization_code"}
	created := f.expect(t, 201, f.limited, "POST", acme+"/clients", map[string]any{
		"id": "web", "grants": code, "redirect_uris": []string{"https://web.example.com/cb"},
		"backchannel_logout_uri": "https://web.example.com/backchannel", "backchannel_logout_session_required": true,
	})
	if created.body["backchannel_logout_uri"] != "https://web.example.com/backchannel" || created.body["backchannel_logout_session_required"] != true {
		t.Errorf("%s", created.raw)
	}
	read := f.expect(t, 200, f.limited, "GET", acme+"/clients/web", nil)
	if read.body["backchannel_logout_uri"] != "https://web.example.com/backchannel" || read.body["backchannel_logout_session_required"] != true {
		t.Errorf("%s", read.raw)
	}
	// A client without them shows the flag off and no address.
	plain := f.expect(t, 201, f.limited, "POST", acme+"/clients", map[string]any{"id": "svc", "grants": []string{"client_credentials"}})
	if plain.body["backchannel_logout_uri"] != nil || plain.body["backchannel_logout_session_required"] != false {
		t.Errorf("%s", plain.raw)
	}

	// The audit log says that there is an address, not what it is.
	var details string
	if err := f.pool.QueryRow(ctx, "SELECT details::text FROM audit_events WHERE action = 'client.create' AND target_id = 'web'").Scan(&details); err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal([]byte(details), &d); err != nil || d["backchannel_logout"] != true || d["backchannel_logout_session_required"] != true || strings.Contains(details, "web.example.com/backchannel") {
		t.Errorf("details %s %v", details, err)
	}

	// The rules of internal/egress apply when the address is saved.
	for name, uri := range map[string]string{
		"plain http":         "http://web.example.com/backchannel",
		"loopback http, off": "http://127.0.0.1/backchannel",
		"user info":          "https://user:pw@web.example.com/backchannel",
		"fragment":           "https://web.example.com/backchannel#x",
		"local name":         "https://app.internal/backchannel",
		"localhost":          "https://localhost/backchannel",
		"other port":         "https://web.example.com:8443/backchannel",
		"not a URL":          "web.example.com",
		"wildcard":           "https://*.example.com/backchannel",
	} {
		r := f.do(t, f.limited, "POST", acme+"/clients", map[string]any{"id": "bad", "grants": code, "backchannel_logout_uri": uri})
		if r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
		r = f.do(t, f.limited, "PUT", acme+"/clients/web", map[string]any{"grants": code, "public": false, "management_api": false, "disabled": false, "backchannel_logout_uri": uri})
		if r.status != 400 {
			t.Errorf("update, %s: %d %s", name, r.status, r.raw)
		}
	}
	for name, change := range map[string]map[string]any{
		"the flag alone":     {"backchannel_logout_session_required": true},
		"without the grant":  {"grants": []string{"client_credentials"}, "backchannel_logout_uri": "https://web.example.com/backchannel"},
		"public and no code": {"public": true, "grants": []string{"refresh_token"}, "backchannel_logout_uri": "https://web.example.com/backchannel"},
	} {
		body := map[string]any{"id": "bad", "grants": code}
		maps.Copy(body, change)
		if r := f.do(t, f.limited, "POST", acme+"/clients", body); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}
	// The address of the system realm: a client there has no OpenID Connect settings.
	f.expectError(t, 400, "invalid_request", f.system, "POST", "/tenants/system/clients", map[string]any{
		"id": "sys", "grants": code, "backchannel_logout_uri": "https://web.example.com/backchannel"})

	// Update and clear it.
	updated := f.expect(t, 200, f.limited, "PUT", acme+"/clients/web", map[string]any{
		"grants": code, "public": false, "management_api": false, "disabled": false,
		"redirect_uris": []string{"https://web.example.com/cb"}, "backchannel_logout_uri": "https://other.example.com/out"})
	if updated.body["backchannel_logout_uri"] != "https://other.example.com/out" || updated.body["backchannel_logout_session_required"] != false {
		t.Errorf("%s", updated.raw)
	}
	cleared := f.expect(t, 200, f.limited, "PUT", acme+"/clients/web", map[string]any{
		"grants": code, "public": false, "management_api": false, "disabled": false, "redirect_uris": []string{"https://web.example.com/cb"}})
	if cleared.body["backchannel_logout_uri"] != nil {
		t.Errorf("%s", cleared.raw)
	}
}
