package api_test

import (
	"context"
	"log/slog"
	"testing"

	"github.com/tugrahq/tugra/internal/declarative"
)

var base = map[string]any{"refresh_idle_seconds": 3600, "refresh_max_seconds": 86400}

func with(extra map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func TestMFAPolicySetting(t *testing.T) {
	f := newFixture(t)
	acme := "/tenants/acme/settings"
	if r := f.expect(t, 200, f.root, "GET", acme, nil); r.body["mfa"] != "off" {
		t.Errorf("default %v", r.body)
	}
	for _, policy := range []string{"required", "optional", "off", "required"} {
		if r := f.expect(t, 200, f.root, "PUT", acme, with(map[string]any{"mfa": policy})); r.body["mfa"] != policy {
			t.Errorf("%s: %v", policy, r.body)
		}
		if r := f.expect(t, 200, f.root, "GET", acme, nil); r.body["mfa"] != policy {
			t.Errorf("%s read back: %v", policy, r.body)
		}
	}
	// A body of an older caller has no mfa. The policy stays, and the answer says so.
	if r := f.expect(t, 200, f.root, "PUT", acme, with(map[string]any{"refresh_idle_seconds": 7200})); r.body["mfa"] != "required" {
		t.Errorf("answer %v", r.body)
	}
	if r := f.expect(t, 200, f.root, "GET", acme, nil); r.body["mfa"] != "required" || r.body["refresh_idle_seconds"] != float64(7200) {
		t.Errorf("an old body changed the policy: %v", r.body)
	}
	for _, bad := range []any{"sometimes", "REQUIRED", " off", 1, true} {
		f.expectError(t, 400, "invalid_request", f.root, "PUT", acme, with(map[string]any{"mfa": bad}))
	}
	if r := f.expect(t, 200, f.root, "GET", acme, nil); r.body["mfa"] != "required" {
		t.Errorf("a refused request changed the policy: %v", r.body)
	}
	// Another tenant is not affected.
	if r := f.expect(t, 200, f.globex, "GET", "/tenants/globex/settings", nil); r.body["mfa"] != "off" {
		t.Errorf("globex %v", r.body)
	}
}

func TestMFAPolicyNeedsTheRightCaller(t *testing.T) {
	f := newFixture(t)
	required := with(map[string]any{"mfa": "required"})
	// Without tugra:settings:write.
	f.expectError(t, 403, "insufficient_permission", f.limited, "PUT", "/tenants/acme/settings", required)
	// The token of another tenant, and of a tenant administrator for the system realm, is not a token of that realm.
	f.expectError(t, 401, "invalid_token", f.globex, "PUT", "/tenants/acme/settings", required)
	f.expectError(t, 401, "invalid_token", f.root, "PUT", "/tenants/system/settings", required)
	f.expectError(t, 401, "invalid_token", f.root, "GET", "/tenants/system/settings", nil)
	if r := f.expect(t, 200, f.system, "GET", "/tenants/system/settings", nil); r.body["mfa"] != "off" {
		t.Errorf("system default %v", r.body)
	}
	if r := f.expect(t, 200, f.system, "PUT", "/tenants/system/settings", required); r.body["mfa"] != "required" {
		t.Errorf("%v", r.body)
	}
	if r := f.expect(t, 200, f.system, "GET", "/tenants/acme/settings", nil); r.body["mfa"] != "off" {
		t.Errorf("a system policy changed a tenant: %v", r.body)
	}
	// A system caller may set the policy of a tenant.
	f.expect(t, 200, f.system, "PUT", "/tenants/acme/settings", with(map[string]any{"mfa": "optional"}))
	if r := f.expect(t, 200, f.system, "GET", "/tenants/system/settings", nil); r.body["mfa"] != "required" {
		t.Errorf("a tenant policy changed the system: %v", r.body)
	}
}

func TestMFAPolicyChangesAreAudited(t *testing.T) {
	f := newFixture(t)
	f.expect(t, 200, f.root, "PUT", "/tenants/acme/settings", with(map[string]any{"mfa": "optional"}))
	f.expect(t, 200, f.root, "PUT", "/tenants/acme/settings", with(map[string]any{"mfa": "required"}))
	f.expect(t, 200, f.root, "PUT", "/tenants/acme/settings", base) // keeps required
	f.expect(t, 200, f.system, "PUT", "/tenants/system/settings", with(map[string]any{"mfa": "required"}))
	var got [][2]any
	for _, e := range f.events(t, "acme") {
		if e.Action == "settings.update" {
			got = append(got, [2]any{e.Details["mfa_previous"], e.Details["mfa"]})
		}
	}
	want := [][2]any{{"off", "optional"}, {"optional", "required"}, {"required", "required"}}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("event %d: %v, want %v", i, got[i], want[i])
		}
	}
	events := f.events(t, "system")
	if e := events[len(events)-1]; e.Action != "settings.update" || e.Target.ID != "system" || e.Details["mfa_previous"] != "off" || e.Details["mfa"] != "required" {
		t.Errorf("%+v", e)
	}
}

func TestMFAPolicyOfTheFileIsLocked(t *testing.T) {
	f := newFixture(t)
	file, err := declarative.Parse([]byte(`version: 1
system:
  settings:
    mfa: required
tenants:
  - id: acme
    adopt: true
    settings:
      mfa: optional
`), declarative.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := declarative.Apply(context.Background(), f.pool, file, f.mail, f.idps, nil, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	const managed = "managed_by_configuration"
	f.expectError(t, 409, managed, f.system, "PUT", "/tenants/system/settings", with(map[string]any{"mfa": "off"}))
	f.expectError(t, 409, managed, f.system, "PUT", "/tenants/system/settings", base)
	f.expectError(t, 409, managed, f.root, "PUT", "/tenants/acme/settings", with(map[string]any{"mfa": "off"}))
	if r := f.expect(t, 200, f.system, "GET", "/tenants/system/settings", nil); r.body["mfa"] != "required" {
		t.Errorf("%v", r.body)
	}
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/settings", nil); r.body["mfa"] != "optional" {
		t.Errorf("%v", r.body)
	}
}

func TestSuspiciousSignInSetting(t *testing.T) {
	f := newFixture(t)
	acme := "/tenants/acme/settings"
	if r := f.expect(t, 200, f.root, "GET", acme, nil); r.body["suspicious_sign_in"] != "off" {
		t.Errorf("default %v", r.body)
	}
	for _, mode := range []string{"notify", "step_up", "off"} {
		if r := f.expect(t, 200, f.root, "PUT", acme, with(map[string]any{"suspicious_sign_in": mode})); r.body["suspicious_sign_in"] != mode {
			t.Errorf("%s: %v", mode, r.body)
		}
		if r := f.expect(t, 200, f.root, "GET", acme, nil); r.body["suspicious_sign_in"] != mode {
			t.Errorf("%s read back: %v", mode, r.body)
		}
	}
	f.expect(t, 200, f.root, "PUT", acme, with(map[string]any{"suspicious_sign_in": "notify"}))
	// A body without the field keeps it.
	f.expect(t, 200, f.root, "PUT", acme, with(map[string]any{"refresh_idle_seconds": 7200}))
	if r := f.expect(t, 200, f.root, "GET", acme, nil); r.body["suspicious_sign_in"] != "notify" {
		t.Errorf("an old body changed the setting: %v", r.body)
	}
	for _, bad := range []any{"sometimes", "NOTIFY", 1, true} {
		f.expectError(t, 400, "invalid_request", f.root, "PUT", acme, with(map[string]any{"suspicious_sign_in": bad}))
	}
	if r := f.expect(t, 200, f.globex, "GET", "/tenants/globex/settings", nil); r.body["suspicious_sign_in"] != "off" {
		t.Errorf("globex %v", r.body)
	}
}
