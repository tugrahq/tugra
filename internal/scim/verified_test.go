package scim_test

import (
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
)

// trust sets the tenant setting scim_email_verified of acme.
func (f fixture) trust(t *testing.T, policy directory.SCIMEmailVerifiedPolicy) {
	t.Helper()
	s, err := directory.GetSettings(ctx, f.pool, "acme")
	if err != nil {
		t.Fatal(err)
	}
	s.SCIMEmailVerified = policy
	if err := directory.UpdateSettings(ctx, f.pool, "acme", s); err != nil {
		t.Fatal(err)
	}
}

func (f fixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// auditDetails returns the details of the newest event of the action.
func (f fixture) auditDetails(t *testing.T, action string) map[string]any {
	t.Helper()
	events, err := audit.List(ctx, f.pool, "acme", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Action == action && e.Actor.Type == audit.SCIM {
			return e.Details
		}
	}
	t.Fatalf("no %s event of SCIM", action)
	return nil
}

func TestSCIMEmailVerifiedDefaultsToOff(t *testing.T) {
	f := newFixture(t)
	s, err := directory.GetSettings(ctx, f.pool, "acme")
	if err != nil || s.SCIMEmailVerified != directory.SCIMEmailVerifiedOff {
		t.Fatalf("default %q, %v", s.SCIMEmailVerified, err)
	}
	id := f.create(t, entraUser("off@example.com", "e-off")).str("id")
	if f.user(t, id).EmailVerified {
		t.Error("the address is verified with the setting off")
	}
	// A request that changes nothing does not verify it either.
	f.do(t, f.scim, "PUT", "/Users/"+id, entraUser("off@example.com", "e-off")).wantStatus(t, 200)
	if f.user(t, id).EmailVerified {
		t.Error("an update verified the address with the setting off")
	}
	if got := f.auditDetails(t, "user.create"); got["email_verified"] != false {
		t.Errorf("audit details %v", got)
	}
}

func TestSCIMEmailVerifiedOnForNewUsers(t *testing.T) {
	f := newFixture(t)
	f.trust(t, directory.SCIMEmailVerifiedOn)
	id := f.create(t, entraUser("on@example.com", "e-on")).str("id")
	u := f.user(t, id)
	if !u.EmailVerified || u.State != "invited" {
		t.Errorf("user %+v", u)
	}
	if got := f.auditDetails(t, "user.create"); got["email_verified"] != true || got["invitation"] != "sent" {
		t.Errorf("audit details %v", got)
	}
	if emails := f.invited.emails(); len(emails) != 1 {
		t.Errorf("invitations %v", emails)
	}
	// A user without an address has nothing to verify.
	noMail := f.create(t, map[string]any{"userName": "only-a-username", "externalId": "e-2"}).str("id")
	if f.user(t, noMail).EmailVerified {
		t.Error("a user without an address is verified")
	}
	// An address that a user holds is not taken over: SCIM creates no second user.
	other, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "held@example.com", Name: "Held"}, Password: "a long password"})
	if err != nil {
		t.Fatal(err)
	}
	f.do(t, f.scim, "POST", "/Users", entraUser("held@example.com", "e-3")).wantError(t, 409, "uniqueness")
	if f.user(t, other.Subject()).EmailVerified {
		t.Error("a refused create verified the address of another user")
	}
}

func TestSCIMEmailVerifiedAfterAChangeOfAddress(t *testing.T) {
	f := newFixture(t)
	id := f.create(t, entraUser("old@example.com", "e-ch")).str("id")
	rename := patch(op("replace", "userName", "new@example.com"))
	// Off: the new address is not verified.
	f.do(t, f.scim, "PUT", "/Users/"+id, entraUser("old@example.com", "e-ch")).wantStatus(t, 200)
	f.trust(t, directory.SCIMEmailVerifiedOn)
	// On: a change makes the user verified, and the audit event says so.
	f.do(t, f.scim, "PATCH", "/Users/"+id, rename).wantStatus(t, 200)
	if u := f.user(t, id); !u.EmailVerified || u.Email != "new@example.com" {
		t.Errorf("user %+v", u)
	}
	d := f.auditDetails(t, "user.update")
	if d["email_verified_by_source"] != true || d["email_verified_before"] != false || d["email_verified"] != true {
		t.Errorf("audit details %v", d)
	}
	// Off again: the next address is unverified, as always.
	f.trust(t, directory.SCIMEmailVerifiedOff)
	f.do(t, f.scim, "PATCH", "/Users/"+id, patch(op("replace", "userName", "newer@example.com"))).wantStatus(t, 200)
	if u := f.user(t, id); u.EmailVerified || u.Email != "newer@example.com" {
		t.Errorf("user %+v", u)
	}
}

// A user whose address was verified keeps what they have when the address
// changes: the source says the new one is theirs too.
func TestSCIMEmailVerifiedKeepsAVerifiedAccount(t *testing.T) {
	f := newFixture(t)
	f.trust(t, directory.SCIMEmailVerifiedOn)
	u, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "kept@example.com", Name: "Kept"}, Password: "a long password"})
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.MarkEmailVerified(ctx, f.pool, "acme", u.ID); err != nil {
		t.Fatal(err)
	}
	f.do(t, f.scim, "PATCH", "/Users/"+u.Subject(), patch(op("replace", "userName", "kept2@example.com"))).wantStatus(t, 200)
	got := f.user(t, u.Subject())
	if !got.EmailVerified || got.State != "active" || got.Email != "kept2@example.com" {
		t.Errorf("user %+v", got)
	}
	if _, err := directory.AuthenticateUser(ctx, f.pool, "acme", "kept2@example.com", "a long password", nil); err != nil {
		t.Errorf("the password of a verified account was taken away: %v", err)
	}
	if d := f.auditDetails(t, "user.update"); d["account_cleaned"] != nil {
		t.Errorf("audit details %v", d)
	}
}

// The pre-registration takeover rule of docs/decisions.md: an account whose
// address was never verified may be held by somebody who made it for a person
// that it was not made for. Marking the address verified takes everything of it
// away, as the link of a social identity does.
func TestSCIMEmailVerifiedCleansAnUnverifiedAccount(t *testing.T) {
	f := newFixture(t)
	victim, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "victim@example.com", Name: "Victim"}, Password: "attacker knows this"})
	if err != nil {
		t.Fatal(err)
	}
	bystander, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "bystander@example.com", Name: "Bystander"}, Password: "a long password"})
	if err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	for tag, id := range map[string]any{"v": victim.ID, "b": bystander.ID} {
		exec("INSERT INTO sso_sessions (tenant_id, user_id, token_hash) VALUES ('acme', $1, convert_to($2::text, 'UTF8'))", id, "h"+tag)
		exec("INSERT INTO totp_factors (tenant_id, user_id, secret, confirmed_at) VALUES ('acme', $1, 'x', now())", id)
		exec("INSERT INTO passkeys (tenant_id, user_id, credential_id, rp_id, name, credential) VALUES ('acme', $1, convert_to($2::text, 'UTF8'), 'id.example.com', 'k', '{}')", id, "c"+tag)
		exec("INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('acme', $1, 'google', $2)", id, "sub-"+tag)
	}
	// The identity source finds the account by its address, and writes it.
	f.trust(t, directory.SCIMEmailVerifiedOff)
	f.do(t, f.scim, "PUT", "/Users/"+victim.Subject(), entraUser("victim@example.com", "e-victim")).wantStatus(t, 200)
	if got := f.user(t, victim.Subject()); got.EmailVerified {
		t.Fatal("verified with the setting off")
	}
	if _, err := directory.AuthenticateUser(ctx, f.pool, "acme", "victim@example.com", "attacker knows this", nil); err != nil {
		t.Fatalf("setting off must change nothing: %v", err)
	}

	f.trust(t, directory.SCIMEmailVerifiedOn)
	r := f.do(t, f.scim, "PUT", "/Users/"+victim.Subject(), entraUser("victim@example.com", "e-victim")).wantStatus(t, 200)
	if r.body["active"] != true {
		t.Errorf("the user is not active for the source: %s", r.raw)
	}
	got := f.user(t, victim.Subject())
	if !got.EmailVerified || got.State != "invited" {
		t.Errorf("user %+v", got)
	}
	if _, err := directory.AuthenticateUser(ctx, f.pool, "acme", "victim@example.com", "attacker knows this", nil); err == nil {
		t.Error("the password of the pre-registered account still works")
	}
	for name, query := range map[string]string{
		"open sso sessions": "SELECT count(*) FROM sso_sessions WHERE user_id = $1 AND ended_at IS NULL",
		"second factors":    "SELECT count(*) FROM totp_factors WHERE user_id = $1",
		"passkeys":          "SELECT count(*) FROM passkeys WHERE user_id = $1",
		"identities":        "SELECT count(*) FROM user_identities WHERE user_id = $1",
	} {
		if n := f.count(t, query, victim.ID); n != 0 {
			t.Errorf("%s left: %d", name, n)
		}
		if n := f.count(t, query, bystander.ID); n != 1 {
			t.Errorf("%s of another user: %d, want 1", name, n)
		}
	}
	if emails := f.invited.emails(); len(emails) != 1 || emails[0] != "victim@example.com" {
		t.Errorf("the person is invited to choose a password: %v", emails)
	}
	d := f.auditDetails(t, "user.update")
	if d["email_verified_by_source"] != true || d["email_verified_before"] != false || d["account_cleaned"] != true {
		t.Errorf("audit details %v", d)
	}
	if _, err := directory.AuthenticateUser(ctx, f.pool, "acme", "bystander@example.com", "a long password", nil); err != nil {
		t.Errorf("another user lost the password: %v", err)
	}
	if f.user(t, bystander.Subject()).EmailVerified {
		t.Error("another user was verified")
	}
}

// A suspended user who is made active again by the source gets the same clean-up
// and then an invitation: the pre-registered password must not come back.
func TestSCIMEmailVerifiedCleansASuspendedAccountOnReactivation(t *testing.T) {
	f := newFixture(t)
	u, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "away@example.com", Name: "Away"}, Password: "attacker knows this"})
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.SetState(ctx, f.pool, "acme", u.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	f.trust(t, directory.SCIMEmailVerifiedOn)
	f.do(t, f.scim, "PATCH", "/Users/"+u.Subject(), patch(op("replace", "active", true))).wantStatus(t, 200)
	got := f.user(t, u.Subject())
	if !got.EmailVerified || got.State != "invited" {
		t.Errorf("user %+v", got)
	}
	if _, err := directory.AuthenticateUser(ctx, f.pool, "acme", "away@example.com", "attacker knows this", nil); err == nil {
		t.Error("the old password works again")
	}
	if len(f.invited.emails()) != 1 {
		t.Errorf("invitations %v", f.invited.emails())
	}
}

// A user who is only invited holds nothing, so the invitation stays valid.
func TestSCIMEmailVerifiedKeepsTheInvitationOfAnInvitedUser(t *testing.T) {
	f := newFixture(t)
	id := f.create(t, entraUser("wait@example.com", "e-wait")).str("id")
	if _, err := f.pool.Exec(ctx, "INSERT INTO one_time_tokens (tenant_id, purpose, subject, hash, expires_at) VALUES ('acme', 'invitation', $1, convert_to('x', 'UTF8'), now() + interval '1 hour')", id); err != nil {
		t.Fatal(err)
	}
	f.trust(t, directory.SCIMEmailVerifiedOn)
	f.do(t, f.scim, "PUT", "/Users/"+id, entraUser("wait@example.com", "e-wait")).wantStatus(t, 200)
	u := f.user(t, id)
	if !u.EmailVerified || u.State != "invited" {
		t.Errorf("user %+v", u)
	}
	if n := f.count(t, "SELECT count(*) FROM one_time_tokens WHERE subject = $1 AND purpose = 'invitation'", id); n != 1 {
		t.Errorf("invitation tokens: %d", n)
	}
	if d := f.auditDetails(t, "user.update"); d["account_cleaned"] != nil || d["email_verified_by_source"] != true {
		t.Errorf("audit details %v", d)
	}
}
