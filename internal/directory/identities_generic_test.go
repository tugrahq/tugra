package directory

import (
	"errors"
	"fmt"
	"testing"
)

const corp = "https://login.example.com/realms/corp"

func genericClaims(email string) SocialClaims {
	return SocialClaims{Provider: "corp", Issuer: corp, Subject: "sub-1", Email: email, EmailVerified: true, Name: "Ada"}
}

func TestProviderSlug(t *testing.T) {
	for _, ok := range []string{"corp", "my-idp", "okta2", "a1b", strings32} {
		if !IsProviderSlug(ok) {
			t.Errorf("%q is refused", ok)
		}
	}
	for _, bad := range []string{"", "ab", "Corp", "1corp", "corp-", "-corp", "co--rp", "co_rp", "co.rp", "google", "apple", "oidc", "social", "callback", "test", strings32 + "x", "corp/x", "cörp"} {
		if IsProviderSlug(bad) {
			t.Errorf("%q is accepted", bad)
		}
	}
}

const strings32 = "abcdefghijklmnopqrstuvwxyz012345"

func TestSocialClaimsOfGenericProviders(t *testing.T) {
	f := newSocial(t)
	ada := f.user("ada@example.com", stateActive, true)
	for name, c := range map[string]SocialClaims{
		"generic without issuer": {Provider: "corp", Subject: "s"},
		"fixed with an issuer":   {Provider: "google", Subject: "s", Issuer: corp},
		"reserved":               {Provider: "oidc", Subject: "s", Issuer: corp},
		"bad slug":               {Provider: "Corp", Subject: "s", Issuer: corp},
	} {
		if _, err := LinkIdentity(ctx, f.pool, "acme", ada.ID, c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := ResolveSocialPolicy(ctx, f.pool, "acme", c, SocialPolicy{}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s (resolve): %v", name, err)
		}
	}
}

// A generic provider links by address only when it is set to, and the same
// address is refused with a reason that says so otherwise.
func TestGenericProviderLinksByAddressOnlyWhenSet(t *testing.T) {
	f := newSocial(t)
	ada := f.user("ada@example.com", stateActive, true)

	if _, err := ResolveSocialPolicy(ctx, f.pool, "acme", genericClaims("ada@example.com"), SocialPolicy{AllowSignUp: true}); !errors.Is(err, ErrSocialAccountExists) {
		t.Fatalf("default: %v, want ErrSocialAccountExists", err)
	}
	if n := f.count("SELECT count(*) FROM user_identities WHERE user_id = $1", ada.ID); n != 0 {
		t.Fatalf("%d identities after a refusal", n)
	}
	if !f.hasPassword(ada.ID) {
		t.Fatal("a refusal changed the account")
	}

	res, err := ResolveSocialPolicy(ctx, f.pool, "acme", genericClaims("ada@example.com"), SocialPolicy{LinkByEmail: true})
	if err != nil || res.Outcome != OutcomeLinked || res.User.ID != ada.ID || res.How != HowEmail {
		t.Fatalf("link_by_email: %+v, %v", res, err)
	}
	var issuer string
	if err := f.pool.QueryRow(ctx, "SELECT issuer FROM user_identities WHERE user_id = $1", ada.ID).Scan(&issuer); err != nil || issuer != corp {
		t.Fatalf("issuer of the identity = %q, %v", issuer, err)
	}

	// Google and Apple are as they were: they link by address without a setting.
	grace := f.user("grace@example.com", stateActive, true)
	res, err = ResolveSocialPolicy(ctx, f.pool, "acme", SocialClaims{Provider: "google", Subject: "g-1", Email: "grace@example.com", EmailVerified: true, HostedDomain: "example.com"}, SocialPolicy{})
	if err != nil || res.Outcome != OutcomeLinked || res.User.ID != grace.ID {
		t.Fatalf("google: %+v, %v", res, err)
	}
}

func TestGenericProviderRefusesInvitedAndUnverifiedAddressesToo(t *testing.T) {
	f := newSocial(t)
	f.user("invited@example.com", stateInvited, false)
	f.user("unverified@example.com", stateActive, false)
	f.user("suspended@example.com", stateSuspended, true)
	for _, email := range []string{"invited@example.com", "unverified@example.com", "suspended@example.com"} {
		if _, err := ResolveSocialPolicy(ctx, f.pool, "acme", genericClaims(email), SocialPolicy{AllowSignUp: true}); !errors.Is(err, ErrSocialAccountExists) {
			t.Errorf("%s: %v, want ErrSocialAccountExists", email, err)
		}
	}
	if n := f.count("SELECT count(*) FROM user_identities"); n != 0 {
		t.Errorf("%d identities", n)
	}
}

// A user who holds a permission of Tugra is never linked by address, whatever
// the provider is set to.
func TestGenericProviderNeverLinksAPrivilegedUserByAddress(t *testing.T) {
	f := newSocial(t)
	admin := f.user("root@example.com", stateActive, true)
	plain := f.user("plain@example.com", stateActive, true)
	if err := CreatePermission(ctx, f.pool, "acme", "invoice:read"); err != nil {
		t.Fatal(err)
	}
	if err := CreateRole(ctx, f.pool, "acme", Role{ID: "settings-admin", Name: "Settings", Permissions: []string{"tugra:settings:read"}}); err != nil {
		t.Fatal(err)
	}
	if err := CreateRole(ctx, f.pool, "acme", Role{ID: "invoicing", Name: "Invoicing", Permissions: []string{"invoice:read"}}); err != nil {
		t.Fatal(err)
	}
	if err := AssignRole(ctx, f.pool, "acme", admin.ID, "settings-admin"); err != nil {
		t.Fatal(err)
	}
	if err := AssignRole(ctx, f.pool, "acme", plain.ID, "invoicing"); err != nil {
		t.Fatal(err)
	}
	policy := SocialPolicy{LinkByEmail: true}
	if _, err := ResolveSocialPolicy(ctx, f.pool, "acme", genericClaims("root@example.com"), policy); !errors.Is(err, ErrSocialAccountPrivileged) {
		t.Fatalf("privileged: %v, want ErrSocialAccountPrivileged", err)
	}
	if n := f.count("SELECT count(*) FROM user_identities WHERE user_id = $1", admin.ID); n != 0 {
		t.Fatalf("%d identities of the privileged user", n)
	}
	// A permission of the application is not a permission of Tugra.
	c := genericClaims("plain@example.com")
	c.Subject = "sub-2"
	if res, err := ResolveSocialPolicy(ctx, f.pool, "acme", c, policy); err != nil || res.User.ID != plain.ID {
		t.Fatalf("a user with an application role: %+v, %v", res, err)
	}
	// The privileged user can link on the account page, which proves the account.
	if _, err := LinkIdentity(ctx, f.pool, "acme", admin.ID, genericClaims("root@example.com")); err != nil {
		t.Fatalf("link on the account page: %v", err)
	}
	// And then signs in with the identity.
	res, err := ResolveSocialPolicy(ctx, f.pool, "acme", genericClaims("whatever@example.com"), SocialPolicy{})
	if err != nil || res.Outcome != OutcomeSignedIn || res.User.ID != admin.ID {
		t.Fatalf("a known identity of a privileged user: %+v, %v", res, err)
	}
}

// The rule for a user who holds a permission of Tugra is the same for the
// fixed providers, in every state of the account.
func TestFixedProvidersNeverLinkAPrivilegedUserByAddress(t *testing.T) {
	f := newSocial(t)
	if err := CreateRole(ctx, f.pool, "acme", Role{ID: "operator", Name: "Operator", Permissions: []string{"tugra:users:read"}}); err != nil {
		t.Fatal(err)
	}
	states := []struct {
		state    string
		verified bool
	}{{stateActive, true}, {stateActive, false}, {stateInvited, false}}
	for i, provider := range []string{"google", "apple", "microsoft", "github"} {
		for j, st := range states {
			email := fmt.Sprintf("admin%d-%d@gmail.com", i, j)
			admin := f.user(email, st.state, st.verified)
			if err := AssignRole(ctx, f.pool, "acme", admin.ID, "operator"); err != nil {
				t.Fatal(err)
			}
			c := SocialClaims{Provider: provider, Subject: email, Email: email, EmailVerified: true}
			if _, err := ResolveSocialPolicy(ctx, f.pool, "acme", c, SocialPolicy{AllowSignUp: true, LinkByEmail: true}); !errors.Is(err, ErrSocialAccountPrivileged) {
				t.Errorf("%s, %+v: %v, want ErrSocialAccountPrivileged", provider, st, err)
			}
		}
	}
	if n := f.count("SELECT count(*) FROM user_identities"); n != 0 {
		t.Errorf("%d identities", n)
	}
}

// Google is authoritative for an address only for gmail.com and for a
// Workspace account (the hd claim). Another address is not linked to a user
// that exists; it can still create one.
func TestGoogleLinksByAddressOnlyWhereItIsAuthoritative(t *testing.T) {
	f := newSocial(t)
	tests := []struct {
		email, hd string
		links     bool
	}{
		{"ada@gmail.com", "", true},
		{"ada@corp.example", "corp.example", true},
		{"ada@alias.example", "corp.example", true},
		{"ada@other.example", "", false},
		{"ada@notgmail.com", "", false},
		{"ada@gmail.com.example", "", false},
	}
	for _, tt := range tests {
		u := f.user(tt.email, stateActive, true)
		res, err := ResolveSocialPolicy(ctx, f.pool, "acme", SocialClaims{Provider: "google", Subject: tt.email, Email: tt.email, EmailVerified: true, HostedDomain: tt.hd}, SocialPolicy{AllowSignUp: true})
		if tt.links && (err != nil || res.Outcome != OutcomeLinked || res.User.ID != u.ID) {
			t.Errorf("%s hd=%q: %+v, %v, want a link", tt.email, tt.hd, res, err)
		}
		if !tt.links && !errors.Is(err, ErrSocialAccountExists) {
			t.Errorf("%s hd=%q: %v, want ErrSocialAccountExists", tt.email, tt.hd, err)
		}
	}
	res, err := ResolveSocialPolicy(ctx, f.pool, "acme", SocialClaims{Provider: "google", Subject: "new", Email: "new@other.example", EmailVerified: true}, SocialPolicy{AllowSignUp: true})
	if err != nil || res.Outcome != OutcomeCreated {
		t.Errorf("sign-up with a third-party address: %+v, %v", res, err)
	}
}

func TestGenericProviderCreatesAUserWhenSignUpIsOn(t *testing.T) {
	f := newSocial(t)
	if err := CreateRole(ctx, f.pool, "acme", Role{ID: "member", Name: "Member"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveSocialPolicy(ctx, f.pool, "acme", genericClaims("new@example.com"), SocialPolicy{}); !errors.Is(err, ErrSocialSignUpDisabled) {
		t.Fatalf("sign-up off: %v", err)
	}
	res, err := ResolveSocialPolicy(ctx, f.pool, "acme", genericClaims("new@example.com"), SocialPolicy{AllowSignUp: true, DefaultRoles: []string{"member"}})
	if err != nil || res.Outcome != OutcomeCreated {
		t.Fatalf("%+v, %v", res, err)
	}
	var issuer string
	if err := f.pool.QueryRow(ctx, "SELECT issuer FROM user_identities WHERE user_id = $1", res.User.ID).Scan(&issuer); err != nil || issuer != corp {
		t.Fatalf("issuer = %q, %v", issuer, err)
	}
	// The same person signs in again, with the address changed at the provider.
	again, err := ResolveSocialPolicy(ctx, f.pool, "acme", genericClaims("renamed@example.com"), SocialPolicy{})
	if err != nil || again.Outcome != OutcomeSignedIn || again.User.ID != res.User.ID {
		t.Fatalf("%+v, %v", again, err)
	}
}

// The identity keeps the issuer that it was linked at: a provider that is made
// again under the slug at another server cannot take over the identities.
func TestGenericIdentityIsRefusedAtAnotherIssuer(t *testing.T) {
	f := newSocial(t)
	if _, err := ResolveSocialPolicy(ctx, f.pool, "acme", genericClaims("new@example.com"), SocialPolicy{AllowSignUp: true}); err != nil {
		t.Fatal(err)
	}
	other := genericClaims("new@example.com")
	other.Issuer = "https://evil.example.com/realms/corp"
	if _, err := ResolveSocialPolicy(ctx, f.pool, "acme", other, SocialPolicy{AllowSignUp: true, LinkByEmail: true}); !errors.Is(err, ErrSocialIssuerChanged) {
		t.Fatalf("another issuer: %v, want ErrSocialIssuerChanged", err)
	}
	// The same subject at another slug is another identity.
	third := genericClaims("new@example.com")
	third.Provider = "corp2"
	if _, err := ResolveSocialPolicy(ctx, f.pool, "acme", third, SocialPolicy{AllowSignUp: true}); !errors.Is(err, ErrSocialAccountExists) {
		t.Fatalf("another slug: %v", err)
	}
	if n := f.count("SELECT count(*) FROM user_identities"); n != 1 {
		t.Errorf("%d identities, want 1", n)
	}
}

func TestGenericIdentityCanBeLinkedAndListed(t *testing.T) {
	f := newSocial(t)
	ada := f.user("ada@example.com", stateActive, true)
	got, err := LinkIdentity(ctx, f.pool, "acme", ada.ID, genericClaims("Other@Example.net"))
	if err != nil || got.Provider != "corp" {
		t.Fatalf("%+v, %v", got, err)
	}
	if _, err := LinkIdentity(ctx, f.pool, "acme", ada.ID, genericClaims("Other@Example.net")); !errors.Is(err, ErrIdentityLinked) {
		t.Fatalf("again: %v", err)
	}
}

// A generic provider (OpenID Connect, LDAP, SAML, Microsoft, GitHub) that links
// by address runs the same clean-up as Google: what the maker of an unverified
// account holds is gone, including personal access tokens and identities.
func TestGenericProviderCleansAnUnverifiedAccountItLinksTo(t *testing.T) {
	f := newSocial(t)
	victim := f.user("unverified@example.com", stateActive, false)
	f.exec("INSERT INTO personal_access_tokens (id, tenant_id, user_id, name, secret_hash, scopes) VALUES ('aaaaaaaaaaaaaaaa', 'acme', $1, 'ci', sha256('a'::bytea), '{openid}')", victim.ID)
	f.exec("INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('acme', $1, 'google', 'attacker-sub')", victim.ID)
	res, err := ResolveSocialPolicy(ctx, f.pool, "acme", genericClaims("unverified@example.com"), SocialPolicy{LinkByEmail: true})
	if err != nil || res.Outcome != OutcomeLinked || !res.PasswordCleared || !res.SessionsEnded || res.User.ID != victim.ID {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if f.hasPassword(victim.ID) || !f.get(victim.ID).EmailVerified {
		t.Error("the account was not cleaned")
	}
	if n := f.count("SELECT count(*) FROM personal_access_tokens WHERE user_id = $1", victim.ID); n != 0 {
		t.Errorf("%d personal access tokens left", n)
	}
	if n := f.count("SELECT count(*) FROM user_identities WHERE user_id = $1", victim.ID); n != 1 {
		t.Errorf("%d identities, want only the new one", n)
	}
}
