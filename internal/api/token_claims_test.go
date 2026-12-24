package api_test

import "testing"

func TestTokenClaimsSetting(t *testing.T) {
	f := newFixture(t)
	const path = "/tenants/acme/settings"
	get := func() any { return f.expect(t, 200, f.root, "GET", path, nil).body["token_claims"] }
	if get() != "roles_and_permissions" {
		t.Fatalf("default %v", get())
	}
	body := func(extra map[string]any) map[string]any {
		b := map[string]any{"refresh_idle_seconds": 86400, "refresh_max_seconds": 172800}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	f.expectError(t, 400, "invalid_request", f.root, "PUT", path, body(map[string]any{"token_claims": "permissions_only"}))
	if r := f.expect(t, 200, f.root, "PUT", path, body(map[string]any{"token_claims": "roles_only"})); r.body["token_claims"] != "roles_only" || get() != "roles_only" {
		t.Fatalf("%s", r.raw)
	}
	// A request that leaves the value out keeps it, and says so.
	if r := f.expect(t, 200, f.root, "PUT", path, body(nil)); r.body["token_claims"] != "roles_only" || get() != "roles_only" {
		t.Errorf("%s", r.raw)
	}
	f.expect(t, 200, f.root, "PUT", path, body(map[string]any{"token_claims": "roles_and_permissions"}))
	if get() != "roles_and_permissions" {
		t.Errorf("back to both: %v", get())
	}
}
