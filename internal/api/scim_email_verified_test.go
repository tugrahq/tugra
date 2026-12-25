package api_test

import "testing"

func TestSCIMEmailVerifiedSetting(t *testing.T) {
	f := newFixture(t)
	const path = "/tenants/acme/settings"
	get := func() any { return f.expect(t, 200, f.root, "GET", path, nil).body["scim_email_verified"] }
	if get() != "off" {
		t.Fatalf("default %v", get())
	}
	body := func(extra map[string]any) map[string]any {
		b := map[string]any{"refresh_idle_seconds": 86400, "refresh_max_seconds": 172800}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	f.expectError(t, 400, "invalid_request", f.root, "PUT", path, body(map[string]any{"scim_email_verified": "maybe"}))
	if r := f.expect(t, 200, f.root, "PUT", path, body(map[string]any{"scim_email_verified": "on"})); r.body["scim_email_verified"] != "on" || get() != "on" {
		t.Fatalf("%s", r.raw)
	}
	// A request that leaves the value out keeps it, and says so.
	if r := f.expect(t, 200, f.root, "PUT", path, body(nil)); r.body["scim_email_verified"] != "on" || get() != "on" {
		t.Errorf("%s", r.raw)
	}
	// The audit event of the change has the value.
	var seen []any
	for _, e := range f.events(t, "acme") {
		if e.Action == "settings.update" {
			seen = append(seen, e.Details["scim_email_verified"])
		}
	}
	if len(seen) != 2 || seen[0] != "on" || seen[1] != "on" {
		t.Errorf("audit values %v", seen)
	}
	f.expect(t, 200, f.root, "PUT", path, body(map[string]any{"scim_email_verified": "off"}))
	if get() != "off" {
		t.Errorf("back off: %v", get())
	}
}
