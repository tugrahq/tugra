package api_test

import (
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
)

// factor gives the user a confirmed second factor, without the enrolment flow
// that the totp package tests.
func (f fixture) factor(t *testing.T, tenant string, user pgtype.UUID) {
	t.Helper()
	_, err := f.pool.Exec(ctx, "INSERT INTO totp_factors (tenant_id, user_id, secret, confirmed_at) VALUES ($1, $2, 'x', now())", tenant, user)
	if err != nil {
		t.Fatal(err)
	}
}

func (f fixture) factors(t *testing.T, tenant string, user pgtype.UUID) (n int) {
	t.Helper()
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM totp_factors WHERE tenant_id = $1 AND user_id = $2", tenant, user).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f fixture) resetEvents(t *testing.T, tenant string) (out []string) {
	t.Helper()
	events, err := audit.List(ctx, f.pool, tenant, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Action == "user.mfa_reset" {
			out = append(out, e.Outcome+" "+e.Actor.ID+" "+e.Target.Type+" "+e.Target.ID)
		}
	}
	slices.Reverse(out)
	return out
}

func TestResetMFA(t *testing.T) {
	f := newFixture(t)
	s := signIn(t, f, "acme", "ada@acme.example")
	user := "/tenants/acme/users/" + s.user.Subject()
	mfaEnabled := func() any {
		t.Helper()
		got := f.expect(t, 200, f.readonly, "GET", user, nil).body["mfa_enabled"]
		list := items(f.expect(t, 200, f.readonly, "GET", "/tenants/acme/users", nil))
		if len(list) != 1 || list[0]["mfa_enabled"] != got {
			t.Errorf("list %v, user %v", list, got)
		}
		return got
	}
	if mfaEnabled() != false {
		t.Error("a user without a factor")
	}
	// An enrolment that was not confirmed is no factor.
	f.factor(t, "acme", s.user.ID)
	if _, err := f.pool.Exec(ctx, "UPDATE totp_factors SET confirmed_at = NULL"); err != nil {
		t.Fatal(err)
	}
	if mfaEnabled() != false {
		t.Error("an unconfirmed enrolment")
	}
	if _, err := f.pool.Exec(ctx, "UPDATE totp_factors SET confirmed_at = now()"); err != nil {
		t.Fatal(err)
	}
	if mfaEnabled() != true {
		t.Error("a user with a factor")
	}

	f.expectError(t, 403, "insufficient_permission", f.readonly, "DELETE", user+"/mfa", nil)
	f.expectError(t, 401, "invalid_token", f.globex, "DELETE", user+"/mfa", nil)
	f.expectError(t, 404, "not_found", f.globex, "DELETE", "/tenants/globex/users/"+s.user.Subject()+"/mfa", nil)
	f.expectError(t, 404, "not_found", f.limited, "DELETE", "/tenants/acme/users/nobody/mfa", nil)
	if f.factors(t, "acme", s.user.ID) != 1 || !s.refreshes(t, &s.direct) {
		t.Fatal("a refused reset changed something")
	}

	f.expect(t, 204, f.limited, "DELETE", user+"/mfa", nil)
	if f.factors(t, "acme", s.user.ID) != 0 || mfaEnabled() != false {
		t.Error("the factor is still there")
	}
	if s.refreshes(t, &s.direct) || s.refreshes(t, &s.linked) || s.browserSignedIn(t) {
		t.Error("a session outlived the reset")
	}
	// Nothing left to reset.
	f.expectError(t, 404, "not_found", f.limited, "DELETE", user+"/mfa", nil)
	if got, want := f.resetEvents(t, "acme"), []string{"success limited user " + s.user.Subject()}; !slices.Equal(got, want) {
		t.Errorf("events %v, want %v", got, want)
	}
}

func TestResetMFAEscalation(t *testing.T) {
	f := newFixture(t)
	s := signIn(t, f, "acme", "boss@acme.example")
	if err := directory.AssignRole(ctx, f.pool, "acme", s.user.ID, "root-role"); err != nil {
		t.Fatal(err)
	}
	f.factor(t, "acme", s.user.ID)
	path := "/tenants/acme/users/" + s.user.Subject() + "/mfa"
	f.expectError(t, 403, "escalation", f.limited, "DELETE", path, nil)
	if f.factors(t, "acme", s.user.ID) != 1 || !s.refreshes(t, &s.direct) {
		t.Fatal("a refused reset changed something")
	}
	f.expect(t, 204, f.root, "DELETE", path, nil)
	want := []string{"denied limited user " + s.user.Subject(), "success root user " + s.user.Subject()}
	if got := f.resetEvents(t, "acme"); !slices.Equal(got, want) {
		t.Errorf("events %v, want %v", got, want)
	}
}

// Users of the system realm are reset from the command line only.
func TestResetMFASystemRealm(t *testing.T) {
	f := newFixture(t)
	admin, err := directory.CreateUser(ctx, f.pool, directory.SystemTenant, directory.NewUser{Profile: directory.Profile{Username: "admin"}, Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	f.factor(t, directory.SystemTenant, admin.ID)
	f.expectError(t, 409, "conflict", f.system, "DELETE", "/tenants/system/users/"+admin.Subject()+"/mfa", nil)
	if f.factors(t, directory.SystemTenant, admin.ID) != 1 {
		t.Error("the factor is gone")
	}
	if got := f.resetEvents(t, directory.SystemTenant); len(got) != 1 || got[0] != "denied automation user "+admin.Subject() {
		t.Errorf("events %v", got)
	}
}

func TestResetRecoveryCodes(t *testing.T) {
	f := newFixture(t)
	s := signIn(t, f, "acme", "ada@acme.example")
	user := "/tenants/acme/users/" + s.user.Subject()
	path := user + "/mfa/recovery-codes"
	left := func() any { return f.expect(t, 200, f.readonly, "GET", user, nil).body["recovery_codes_left"] }
	count := func() (n int) {
		if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM mfa_recovery_codes WHERE tenant_id = 'acme' AND user_id = $1", s.user.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Without a factor there is no count to show, and nothing to reset.
	if got := left(); got != float64(0) {
		t.Errorf("a count without a factor: %v", got)
	}
	f.expectError(t, 404, "not_found", f.limited, "DELETE", path, nil)

	f.factor(t, "acme", s.user.ID)
	for i := range 3 {
		if _, err := f.pool.Exec(ctx, "INSERT INTO mfa_recovery_codes (tenant_id, user_id, code_hash) VALUES ('acme', $1, $2)", s.user.ID, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if got := left(); got != float64(3) {
		t.Errorf("count %v", got)
	}
	if list := items(f.expect(t, 200, f.readonly, "GET", "/tenants/acme/users", nil)); len(list) != 1 || list[0]["recovery_codes_left"] != float64(3) {
		t.Errorf("list %v", list)
	}
	f.expectError(t, 403, "insufficient_permission", f.readonly, "DELETE", path, nil)
	f.expectError(t, 404, "not_found", f.globex, "DELETE", "/tenants/globex/users/"+s.user.Subject()+"/mfa/recovery-codes", nil)
	if count() != 3 {
		t.Fatal("a refused reset changed the codes")
	}
	f.expect(t, 204, f.limited, "DELETE", path, nil)
	if count() != 0 || f.factors(t, "acme", s.user.ID) != 1 || !s.refreshes(t, &s.direct) {
		t.Error("the reset changed more or less than the codes")
	}
	if got := left(); got != float64(0) {
		t.Errorf("count after reset %v", got)
	}
	f.expectError(t, 404, "not_found", f.limited, "DELETE", path, nil)
	events, err := audit.List(ctx, f.pool, "acme", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range events {
		if e.Action == "user.mfa_recovery_reset" && e.Outcome == "success" && e.Target.ID == s.user.Subject() {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d audit events", n)
	}
}

func TestResetRecoveryCodesEscalationAndSystem(t *testing.T) {
	f := newFixture(t)
	s := signIn(t, f, "acme", "boss@acme.example")
	if err := directory.AssignRole(ctx, f.pool, "acme", s.user.ID, "root-role"); err != nil {
		t.Fatal(err)
	}
	f.factor(t, "acme", s.user.ID)
	f.expectError(t, 403, "escalation", f.limited, "DELETE", "/tenants/acme/users/"+s.user.Subject()+"/mfa/recovery-codes", nil)
}
