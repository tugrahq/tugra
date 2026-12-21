package api_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
)

func (f fixture) events(t *testing.T, tenant string) []audit.Stored {
	t.Helper()
	events, err := audit.List(ctx, f.pool, tenant, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(events)
	return events
}

func TestAdministratorActionsAreAudited(t *testing.T) {
	f := newFixture(t)
	acme := "/tenants/acme"
	user := f.expect(t, 201, f.root, "POST", acme+"/users", map[string]any{"email": "ada@acme.com", "password": "correct horse battery"}).body["id"].(string)
	f.expect(t, 200, f.root, "GET", acme+"/users", nil) // a read is not recorded
	f.expect(t, 201, f.root, "POST", acme+"/roles", map[string]any{"id": "helper", "permissions": []string{"tugra:users:read"}})
	f.expect(t, 204, f.root, "PUT", acme+"/users/"+user+"/roles/helper", nil)
	f.expect(t, 204, f.root, "PUT", acme+"/users/"+user+"/password", map[string]any{"password": "another long password"})
	f.expect(t, 204, f.root, "PUT", acme+"/users/"+user+"/state", map[string]any{"state": "suspended"})
	f.expect(t, 201, f.root, "POST", acme+"/clients", map[string]any{"id": "app", "grants": []string{"client_credentials"}})
	f.expect(t, 201, f.root, "POST", acme+"/clients/app/secrets", nil)
	f.expect(t, 200, f.root, "PUT", acme+"/settings", map[string]any{"refresh_idle_seconds": 3600, "refresh_max_seconds": 86400})
	// A refused change is recorded too, as denied.
	f.expectError(t, 403, "escalation", f.limited, "POST", acme+"/roles", map[string]any{"id": "sneaky", "permissions": []string{"tugra:settings:write"}})
	f.expectError(t, 403, "system_only", f.root, "POST", acme+"/clients", map[string]any{"id": "newops", "grants": []string{}, "management_api": true})
	// A failed request that is no business of the rules is not.
	f.expectError(t, 404, "not_found", f.root, "DELETE", acme+"/roles/ghost", nil)

	events := f.events(t, "acme")
	var got []string
	for _, e := range events {
		got = append(got, e.Action+"/"+e.Outcome)
	}
	want := []string{
		"user.create/success", "role.create/success", "user.role_assign/success", "user.password_set/success",
		"user.state_set/success", "client.create/success", "client.secret_add/success", "settings.update/success", "role.create/denied", "client.create/denied",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("events\n%v\nwant\n%v", got, want)
	}
	if e := events[0]; e.Actor.Type != audit.Client || e.Actor.ID != "root" || e.Actor.Realm != "acme" || e.Target.Type != "user" || e.Target.ID != user {
		t.Errorf("user.create %+v", e)
	}
	if e := events[1]; e.Target.ID != "helper" || !slices.Equal(e.Details["permissions"].([]any), []any{"tugra:users:read"}) {
		t.Errorf("role.create %+v", e)
	}
	if e := events[2]; e.Target.ID != user || e.Details["role"] != "helper" {
		t.Errorf("user.role_assign %+v", e)
	}
	if e := events[4]; e.Details["state"] != "suspended" {
		t.Errorf("user.state_set %+v", e)
	}
	if e := events[8]; e.Actor.ID != "limited" || e.Target.ID != "sneaky" {
		t.Errorf("denied %+v", e)
	}

	// A system administrator acting in a tenant is in that tenant's log, with their own realm.
	f.expect(t, 204, f.system, "PUT", acme+"/users/"+user+"/state", map[string]any{"state": "active"})
	events = f.events(t, "acme")
	if e := events[len(events)-1]; e.Actor.ID != "automation" || e.Actor.Realm != "system" || e.Action != "user.state_set" {
		t.Errorf("%+v", e)
	}
	// Creating a tenant goes in the system log.
	f.expect(t, 201, f.system, "POST", "/tenants", map[string]any{"id": "initech", "name": "Initech"})
	system := f.events(t, "system")
	if e := system[len(system)-1]; e.Action != "tenant.create" || e.Target.ID != "initech" || e.Actor.ID != "automation" {
		t.Errorf("%+v", e)
	}
	if len(f.events(t, "globex")) != 0 {
		t.Error("another tenant has events")
	}
}

func TestAdministratorEventsHoldNoSecrets(t *testing.T) {
	f := newFixture(t)
	acme := "/tenants/acme"
	user := f.expect(t, 201, f.root, "POST", acme+"/users", map[string]any{"email": "ada@acme.com", "password": "correct horse battery"}).body["id"].(string)
	f.expect(t, 204, f.root, "PUT", acme+"/users/"+user+"/password", map[string]any{"password": "another long password"})
	f.expect(t, 201, f.root, "POST", acme+"/clients", map[string]any{"id": "app", "grants": []string{"client_credentials"}})
	secret := f.expect(t, 201, f.root, "POST", acme+"/clients/app/secrets", nil).body["secret"].(string)
	var dump strings.Builder
	rows, err := f.pool.Query(ctx, "SELECT row_to_json(a)::text FROM audit_events a")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			t.Fatal(err)
		}
		dump.WriteString(row)
	}
	if dump.Len() == 0 {
		t.Fatal("no events")
	}
	for _, s := range []string{"correct horse battery", "another long password", secret, f.root, f.system} {
		if strings.Contains(dump.String(), s) {
			t.Errorf("an event holds %q", s)
		}
	}
}

// Repeating a value does not push an event out of the log, and the log holds
// the lists as they are stored.
func TestAuditRecordsNormalisedLists(t *testing.T) {
	f := newFixture(t)
	acme := "/tenants/acme"
	repeat := func(v string) []string { return slices.Repeat([]string{v}, 500) }
	f.expect(t, 201, f.root, "POST", acme+"/permissions", map[string]any{"name": "invoice:read"})
	f.expect(t, 201, f.root, "POST", acme+"/roles", map[string]any{"id": "helper", "permissions": repeat("invoice:read")})
	f.expectError(t, 403, "escalation", f.limited, "PUT", acme+"/roles/helper", map[string]any{"permissions": repeat("tugra:settings:write")})
	f.expect(t, 201, f.root, "POST", acme+"/clients", map[string]any{"id": "job", "grants": repeat("client_credentials")})
	want := map[string]string{"role.create": "permissions", "role.update": "permissions", "client.create": "grants"}
	for _, e := range f.events(t, "acme") {
		if key, ok := want[e.Action]; ok {
			if values, _ := e.Details[key].([]any); len(values) != 1 {
				t.Errorf("%s: %v", e.Action, e.Details)
			}
			delete(want, e.Action)
		}
	}
	if len(want) != 0 {
		t.Errorf("not recorded: %v", want)
	}
}
