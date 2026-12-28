package social_test

import (
	"context"
	"slices"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idp/idptest"
)

// setPolicy sets the roles and the domains of a provider that is configured.
func (f *fixture) setPolicy(provider string, roles, domains []string) {
	f.t.Helper()
	roles, domains = append([]string{}, roles...), append([]string{}, domains...)
	f.exec(`UPDATE identity_providers SET default_roles = $2, allowed_domains = $3 WHERE tenant_id = 'acme' AND provider = $1`, provider, roles, domains)
}

func (f *fixture) rolesOf(email string) []string {
	f.t.Helper()
	rows, err := f.pool.Query(context.Background(), `SELECT r.role_id FROM user_roles r JOIN users u ON u.id = r.user_id AND u.tenant_id = r.tenant_id WHERE u.tenant_id = 'acme' AND u.email = $1 ORDER BY 1`, email)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func TestDefaultRolesOnlyForTheUserThatTheSignInCreates(t *testing.T) {
	f := newFixture(t)
	for _, id := range []string{"member", "editor"} {
		if err := directory.CreateRole(context.Background(), f.pool, "acme", directory.Role{ID: id, Name: id}); err != nil {
			t.Fatal(err)
		}
	}
	f.configure("acme", "google", true)
	f.setPolicy("google", []string{"member", "editor"}, nil)
	_, last := f.browser().signIn("google")
	_ = wantTokens(t, f, last)
	if got := f.rolesOf("person@example.com"); !slices.Equal(got, []string{"editor", "member"}) {
		t.Fatalf("roles of the new user = %v", got)
	}

	// A user that exists gets nothing from the list, now or at the next sign-in.
	ada := f.user("acme", directory.Profile{Email: "ada@example.com", Name: "Ada"}, "correct horse battery")
	f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
	f.fake.SetUser("google", idptest.User{Subject: "g-ada", Email: "ada@example.com", EmailVerified: true, HostedDomain: "example.com"})
	_, last = f.browser().signIn("google")
	_ = wantTokens(t, f, last)
	_, last = f.browser().signIn("google")
	_ = wantTokens(t, f, last)
	if got := f.rolesOf("ada@example.com"); len(got) != 0 {
		t.Errorf("an existing user got roles %v", got)
	}

	// A role that was deleted since is skipped; the sign-up still works.
	f.exec(`DELETE FROM roles WHERE tenant_id = 'acme' AND id = 'editor'`)
	f.fake.SetUser("google", idptest.User{Subject: "g-bob", Email: "bob@example.com", EmailVerified: true})
	_, last = f.browser().signIn("google")
	_ = wantTokens(t, f, last)
	if got := f.rolesOf("bob@example.com"); !slices.Equal(got, []string{"member"}) {
		t.Errorf("roles of the user after a role was deleted = %v", got)
	}
}

func TestAllowedDomainsApplyToEverySignIn(t *testing.T) {
	f := newFixture(t)
	f.configure("acme", "google", true)
	f.setPolicy("google", nil, []string{"acme.example"})
	check := func(name string, u idptest.User, ok bool) {
		t.Helper()
		f.fake.SetUser("google", u)
		_, last := f.browser().signIn("google")
		if ok {
			_ = wantTokens(t, f, last)
			return
		}
		wantAppError(t, last, "access_denied")
		if got := f.results(); len(got) == 0 || got[len(got)-1] != "google/domain_not_allowed" {
			t.Errorf("%s: results %v", name, got)
		}
	}
	check("workspace account", idptest.User{Subject: "g-1", Email: "a@acme.example", EmailVerified: true, HostedDomain: "acme.example"}, true)
	check("consumer account, no hd", idptest.User{Subject: "g-2", Email: "b@acme.example", EmailVerified: true}, false)
	check("other workspace", idptest.User{Subject: "g-3", Email: "c@acme.example", EmailVerified: true, HostedDomain: "other.example"}, false)
	check("subdomain", idptest.User{Subject: "g-4", Email: "d@mail.acme.example", EmailVerified: true, HostedDomain: "mail.acme.example"}, false)
	if _, ok := f.userByEmail("acme", "b@acme.example"); ok {
		t.Error("a refused sign-in created a user")
	}
	// The user that is in already is refused as soon as the list excludes the domain.
	f.setPolicy("google", nil, []string{"other.example"})
	check("existing user after a change of the list", idptest.User{Subject: "g-1", Email: "a@acme.example", EmailVerified: true, HostedDomain: "acme.example"}, false)
	if n := len(f.audit(t, "acme", "user.create")); n != 1 {
		t.Errorf("%d user.create events", n)
	}
}

func TestAllowedDomainsOfApple(t *testing.T) {
	f := newFixture(t)
	f.configure("acme", "apple", true)
	f.setPolicy("apple", nil, []string{"acme.example"})
	f.fake.SetUser("apple", idptest.User{Subject: "a-1", Email: "abc@privaterelay.appleid.com", EmailVerified: true, PrivateEmail: true})
	_, last := f.browser().signIn("apple")
	wantAppError(t, last, "access_denied")
	f.fake.SetUser("apple", idptest.User{Subject: "a-2", Email: "a@acme.example", EmailVerified: true})
	_, last = f.browser().signIn("apple")
	_ = wantTokens(t, f, last)
}
