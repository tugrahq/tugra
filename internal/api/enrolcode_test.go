package api_test

import (
	"regexp"
	"slices"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
)

func (f fixture) codeEvents(t *testing.T, tenant string) (out []audit.Stored) {
	t.Helper()
	events, err := audit.List(ctx, f.pool, tenant, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Action == "user.mfa_enrol_code_issue" {
			out = append(out, e)
		}
	}
	return out
}

func TestIssueEnrolmentCode(t *testing.T) {
	f := newFixture(t)
	s := signIn(t, f, "acme", "ada@acme.example")
	path := "/tenants/acme/users/" + s.user.Subject() + "/mfa/enrolment-code"

	f.expectError(t, 403, "insufficient_permission", f.readonly, "POST", path, nil)
	f.expectError(t, 401, "invalid_token", f.globex, "POST", path, nil)
	f.expectError(t, 404, "not_found", f.limited, "POST", "/tenants/acme/users/nobody/mfa/enrolment-code", nil)

	r := f.expect(t, 201, f.limited, "POST", path, nil)
	code, _ := r.body["code"].(string)
	if !regexp.MustCompile(`^[0-9]{8}$`).MatchString(code) || r.body["expires_in"] != float64(600) || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("answer %v, %v", r.body, r.header)
	}
	// Only a hash is stored, and the audit log has no code.
	var stored []byte
	if err := f.pool.QueryRow(ctx, "SELECT code_hash FROM mfa_enrolment_codes WHERE tenant_id = 'acme'").Scan(&stored); err != nil || string(stored) == code {
		t.Fatalf("stored %q, %v", stored, err)
	}
	events := f.codeEvents(t, "acme")
	if len(events) != 1 || events[0].Outcome != "success" || events[0].Target.ID != s.user.Subject() || events[0].Actor.ID != "limited" {
		t.Fatalf("events %+v", events)
	}
	if got := events[0].Details; got["code"] != nil {
		t.Errorf("details %v", got)
	}
	// A second code replaces the first.
	f.expect(t, 201, f.limited, "POST", path, nil)
	var n int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM mfa_enrolment_codes").Scan(&n); err != nil || n != 1 {
		t.Errorf("%d rows, %v", n, err)
	}
	// A user with a factor needs none.
	f.factor(t, "acme", s.user.ID)
	f.expectError(t, 409, "conflict", f.limited, "POST", path, nil)
}

func TestIssueEnrolmentCodeEscalationAndSystemRealm(t *testing.T) {
	f := newFixture(t)
	s := signIn(t, f, "acme", "boss@acme.example")
	if err := directory.AssignRole(ctx, f.pool, "acme", s.user.ID, "root-role"); err != nil {
		t.Fatal(err)
	}
	path := "/tenants/acme/users/" + s.user.Subject() + "/mfa/enrolment-code"
	f.expectError(t, 403, "escalation", f.limited, "POST", path, nil)
	var n int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM mfa_enrolment_codes").Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d rows, %v", n, err)
	}
	f.expect(t, 201, f.root, "POST", path, nil)
	got := f.codeEvents(t, "acme")
	outcomes := []string{}
	for _, e := range got {
		outcomes = append(outcomes, e.Outcome)
	}
	slices.Sort(outcomes)
	if !slices.Equal(outcomes, []string{"denied", "success"}) {
		t.Errorf("outcomes %v", outcomes)
	}

	admin, err := directory.CreateUser(ctx, f.pool, directory.SystemTenant, directory.NewUser{Profile: directory.Profile{Username: "admin"}, Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	f.expectError(t, 409, "conflict", f.system, "POST", "/tenants/system/users/"+admin.Subject()+"/mfa/enrolment-code", nil)
}
