package api_test

import (
	"strings"
	"testing"
)

// addPasskey inserts a passkey row as the account page would have made it.
func addPasskey(t *testing.T, f fixture, tenant, user, name string, id byte) {
	t.Helper()
	if _, err := f.pool.Exec(ctx, `INSERT INTO passkeys (tenant_id, user_id, credential_id, rp_id, name, credential, backup_eligible, transports)
		VALUES ($1, $2::uuid, $3, 'api.example.com', $4, '{"PublicKey":"c2VjcmV0"}', true, '{internal}')`, tenant, user, []byte{id}, name); err != nil {
		t.Fatal(err)
	}
}

func TestUserPasskeys(t *testing.T) {
	f := newFixture(t)
	u := linkUsers(t, f)
	acme := "/tenants/acme/users/"
	addPasskey(t, f, "acme", u.withPassword, "Laptop", 1)
	addPasskey(t, f, "acme", u.socialOnly, "Phone", 2)

	list := items(f.expect(t, 200, f.readonly, "GET", acme+u.withPassword+"/passkeys", nil))
	if len(list) != 1 || list[0]["name"] != "Laptop" || list[0]["backup_eligible"] != true || list[0]["id"] == nil || list[0]["created_at"] == nil {
		t.Fatalf("passkeys: %v", list)
	}
	// Nothing of the key leaves the server.
	raw := f.expect(t, 200, f.readonly, "GET", acme+u.withPassword+"/passkeys", nil).raw
	for _, banned := range []string{"c2VjcmV0", "PublicKey", "credential", "public_key", "user_handle"} {
		if strings.Contains(raw, banned) {
			t.Errorf("the answer holds %q: %s", banned, raw)
		}
	}
	id := list[0]["id"].(string)

	// The user has the count.
	if got := f.expect(t, 200, f.readonly, "GET", acme+u.withPassword, nil).body["passkey_count"]; got != float64(1) {
		t.Errorf("passkey_count %v", got)
	}

	f.expectError(t, 404, "not_found", f.root, "GET", acme+"not-a-uuid/passkeys", nil)
	f.expectError(t, 401, "invalid_token", f.globex, "GET", acme+u.withPassword+"/passkeys", nil)
	f.expectError(t, 403, "insufficient_permission", f.readonly, "DELETE", acme+u.withPassword+"/passkeys/"+id, nil)
	// A passkey of another user, unknown, malformed.
	other := items(f.expect(t, 200, f.root, "GET", acme+u.socialOnly+"/passkeys", nil))[0]["id"].(string)
	f.expectError(t, 404, "not_found", f.root, "DELETE", acme+u.withPassword+"/passkeys/"+other, nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", acme+u.withPassword+"/passkeys/00000000-0000-0000-0000-000000000000", nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", acme+u.withPassword+"/passkeys/zzz", nil)
	// Another tenant cannot reach it by the path of its own.
	f.expectError(t, 404, "not_found", f.globex, "DELETE", "/tenants/globex/users/"+u.withPassword+"/passkeys/"+id, nil)
	// The escalation guard.
	addPasskey(t, f, "acme", u.root, "Boss", 3)
	boss := items(f.expect(t, 200, f.root, "GET", acme+u.root+"/passkeys", nil))[0]["id"].(string)
	f.expectError(t, 403, "escalation", f.limited, "DELETE", acme+u.root+"/passkeys/"+boss, nil)
	if got := items(f.expect(t, 200, f.root, "GET", acme+u.root+"/passkeys", nil)); len(got) != 1 {
		t.Errorf("a refused removal went through: %v", got)
	}

	f.expect(t, 204, f.root, "DELETE", acme+u.withPassword+"/passkeys/"+id, nil)
	if got := items(f.expect(t, 200, f.root, "GET", acme+u.withPassword+"/passkeys", nil)); len(got) != 0 {
		t.Errorf("after the removal: %v", got)
	}
	f.expectError(t, 404, "not_found", f.root, "DELETE", acme+u.withPassword+"/passkeys/"+id, nil)
	if got := items(f.expect(t, 200, f.root, "GET", acme+u.socialOnly+"/passkeys", nil)); len(got) != 1 {
		t.Errorf("the passkey of another user went: %v", got)
	}

	var removed []string
	for _, line := range strings.Split(f.auditDump(t), "\n") {
		if strings.Contains(line, `"action":"passkey.remove"`) {
			removed = append(removed, line)
		}
	}
	var ok int
	for _, e := range removed {
		if strings.Contains(e, `"outcome":"success"`) {
			ok++
			if !strings.Contains(e, `"target_id":"`+id+`"`) || strings.Contains(e, "Laptop") {
				t.Errorf("event: %s", e)
			}
		}
	}
	if ok != 1 || !strings.Contains(f.auditDump(t), `"action":"passkey.remove","outcome":"denied"`) {
		t.Errorf("events: %v", removed)
	}
}

func TestTheLastWayToSignInIsNotRemovedByAnAdministrator(t *testing.T) {
	f := newFixture(t)
	u := linkUsers(t, f)
	acme := "/tenants/acme/users/"
	addPasskey(t, f, "acme", u.withPassword, "Only", 1)
	if _, err := f.pool.Exec(ctx, `UPDATE users SET password_hash = NULL WHERE id = $1::uuid`, u.withPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `DELETE FROM user_identities WHERE user_id = $1::uuid`, u.withPassword); err != nil {
		t.Fatal(err)
	}
	id := items(f.expect(t, 200, f.root, "GET", acme+u.withPassword+"/passkeys", nil))[0]["id"].(string)
	f.expectError(t, 409, "last_sign_in_method", f.root, "DELETE", acme+u.withPassword+"/passkeys/"+id, nil)
	if got := items(f.expect(t, 200, f.root, "GET", acme+u.withPassword+"/passkeys", nil)); len(got) != 1 {
		t.Errorf("the last way went: %v", got)
	}
}
