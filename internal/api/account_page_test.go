package api_test

import "testing"

func TestAccountPageSetting(t *testing.T) {
	f := newFixture(t)
	const path = "/tenants/acme/settings"
	get := func() any { return f.expect(t, 200, f.root, "GET", path, nil).body["account_page"] }
	if get() != "on" {
		t.Fatalf("default %v", get())
	}
	body := func(extra map[string]any) map[string]any {
		b := map[string]any{"refresh_idle_seconds": 86400, "refresh_max_seconds": 172800}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	f.expectError(t, 400, "invalid_request", f.root, "PUT", path, body(map[string]any{"account_page": "maybe"}))
	if r := f.expect(t, 200, f.root, "PUT", path, body(map[string]any{"account_page": "off"})); r.body["account_page"] != "off" || get() != "off" {
		t.Fatalf("%s", r.raw)
	}
	// A request that leaves the value out keeps it, and says so.
	if r := f.expect(t, 200, f.root, "PUT", path, body(nil)); r.body["account_page"] != "off" || get() != "off" {
		t.Errorf("%s", r.raw)
	}
	f.expect(t, 200, f.root, "PUT", path, body(map[string]any{"account_page": "on"}))
	if get() != "on" {
		t.Errorf("back on: %v", get())
	}
}
