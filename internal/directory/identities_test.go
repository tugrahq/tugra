package directory

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/onetime"
)

// socialFixture has two tenants and helpers for users in every state.
type socialFixture struct {
	t    *testing.T
	pool *pgxpool.Pool
}

func newSocial(t *testing.T) *socialFixture {
	t.Helper()
	pool := database(t)
	for _, id := range []string{"acme", "globex"} {
		if err := CreateTenant(ctx, pool, id, id); err != nil {
			t.Fatal(err)
		}
	}
	f := &socialFixture{t: t, pool: pool}
	if err := CreateClient(ctx, pool, "acme", Client{ID: "backend", Grants: []string{GrantClientCredentials}}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *socialFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.pool.Exec(ctx, query, args...); err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
}

func (f *socialFixture) count(query string, args ...any) (n int) {
	f.t.Helper()
	if err := f.pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
	return n
}

// user makes a user of acme with a password (unless the state is invited), in
// the state and with the verification that the test needs.
func (f *socialFixture) user(email, state string, verified bool) User {
	f.t.Helper()
	u := NewUser{Profile: Profile{Email: email, Name: "Ada"}}
	if state != stateInvited {
		u.Password = "a long enough password"
	}
	created, err := CreateUser(ctx, f.pool, "acme", u)
	if err != nil {
		f.t.Fatal(err)
	}
	f.exec("UPDATE users SET state = $2, email_verified = $3 WHERE id = $1", created.ID, state, verified)
	return created
}

func (f *socialFixture) get(id pgtype.UUID) User {
	f.t.Helper()
	u, err := GetUser(ctx, f.pool, "acme", id)
	if err != nil {
		f.t.Fatal(err)
	}
	return u
}

func (f *socialFixture) hasPassword(id pgtype.UUID) bool {
	f.t.Helper()
	return f.count("SELECT count(*) FROM users WHERE id = $1 AND password_hash IS NOT NULL", id) == 1
}

func claims(email string) SocialClaims {
	return SocialClaims{Provider: "google", Subject: "sub-" + email, Email: email, EmailVerified: true, HostedDomain: "example.com"}
}

func TestResolveSocialLinkingRules(t *testing.T) {
	type tc struct {
		name        string
		setup       func(f *socialFixture) // users that exist before the sign-in
		claims      SocialClaims
		allowSignUp bool
		wantErr     error
		wantOutcome string
		wantHow     string
		// wantIdentities is the number of identities after, in all of acme.
		wantIdentities int
		wantUsers      int // users of acme after, counting the ones of setup
		check          func(t *testing.T, f *socialFixture, r SocialResult)
	}
	verified := func(f *socialFixture) { f.user("ada@example.com", stateActive, true) }
	for _, c := range []tc{
		{
			name: "verified local account is linked", setup: verified, claims: claims("ada@example.com"),
			wantOutcome: OutcomeLinked, wantHow: HowEmail, wantIdentities: 1, wantUsers: 1,
			check: func(t *testing.T, f *socialFixture, r SocialResult) {
				if !f.hasPassword(r.User.ID) {
					t.Error("linking to a verified account removed the password")
				}
				if r.EmailVerifiedBefore != true || r.PasswordCleared || r.SessionsEnded {
					t.Errorf("result = %+v", r)
				}
			},
		},
		{
			name: "address is matched after normalization", setup: verified,
			claims:      SocialClaims{Provider: "google", Subject: "s1", Email: "  Ada@Example.COM ", EmailVerified: true, HostedDomain: "example.com"},
			wantOutcome: OutcomeLinked, wantHow: HowEmail, wantIdentities: 1, wantUsers: 1,
		},
		{
			name: "unverified provider address links nothing", setup: verified,
			claims:  SocialClaims{Provider: "google", Subject: "s1", Email: "ada@example.com", EmailVerified: false},
			wantErr: ErrSocialEmailNotVerified, wantUsers: 1,
		},
		{
			name:        "unverified provider address creates nothing",
			claims:      SocialClaims{Provider: "google", Subject: "s1", Email: "new@example.com", EmailVerified: false},
			allowSignUp: true, wantErr: ErrSocialEmailNotVerified,
		},
		{
			name: "no address", setup: verified,
			claims:  SocialClaims{Provider: "apple", Subject: "s1", EmailVerified: true},
			wantErr: ErrSocialEmailMissing, wantUsers: 1,
		},
		{
			name:        "address that is not an address",
			claims:      SocialClaims{Provider: "apple", Subject: "s1", Email: "not an address", EmailVerified: true},
			allowSignUp: true, wantErr: ErrSocialEmailMissing,
		},
		{
			name:   "suspended user",
			setup:  func(f *socialFixture) { f.user("ada@example.com", stateSuspended, true) },
			claims: claims("ada@example.com"), allowSignUp: true, wantErr: ErrSocialUserNotUsable, wantUsers: 1,
		},
		{
			name: "invited user becomes active",
			setup: func(f *socialFixture) {
				u := f.user("ada@example.com", stateInvited, false)
				f.exec("INSERT INTO roles (tenant_id, id, name) VALUES ('acme', 'editor', 'Editor')")
				f.exec("INSERT INTO user_roles (tenant_id, user_id, role_id) VALUES ('acme', $1, 'editor')", u.ID)
				f.exec("INSERT INTO one_time_tokens (tenant_id, hash, purpose, subject, expires_at) VALUES ('acme', '\\x01', $1, $2, now() + interval '1 day')", PurposeInvitation, UUIDString(u.ID))
			},
			claims: claims("ada@example.com"), wantOutcome: OutcomeLinked, wantHow: HowInvitation, wantIdentities: 1, wantUsers: 1,
			check: func(t *testing.T, f *socialFixture, r SocialResult) {
				u := f.get(r.User.ID)
				if u.State != stateActive || !u.EmailVerified {
					t.Errorf("user = %+v", u)
				}
				if f.count("SELECT count(*) FROM user_roles WHERE user_id = $1", r.User.ID) != 1 {
					t.Error("the roles of the invitation were dropped")
				}
				if f.count("SELECT count(*) FROM one_time_tokens WHERE purpose = $1", PurposeInvitation) != 0 {
					t.Error("the invitation link still works")
				}
				if f.hasPassword(r.User.ID) {
					t.Error("an invited user has a password after linking")
				}
				if r.User.State != stateActive {
					t.Errorf("result user = %+v", r.User)
				}
			},
		},
		{
			name: "nobody has the address, sign-up off", claims: claims("new@example.com"),
			wantErr: ErrSocialSignUpDisabled,
		},
		{
			name:        "nobody has the address, sign-up on",
			claims:      SocialClaims{Provider: "google", Subject: "s1", Email: "New@Example.com", EmailVerified: true, HostedDomain: "example.com", Name: " Grace Hopper "},
			allowSignUp: true, wantOutcome: OutcomeCreated, wantHow: HowSignUp, wantIdentities: 1, wantUsers: 1,
			check: func(t *testing.T, f *socialFixture, r SocialResult) {
				u := f.get(r.User.ID)
				want := User{ID: r.User.ID, State: stateActive, EmailVerified: true, Profile: Profile{Email: "new@example.com", Name: "Grace Hopper", Metadata: map[string]any{}}}
				if u.ID != want.ID || u.State != want.State || u.EmailVerified != want.EmailVerified || u.Email != want.Email || u.Name != want.Name || u.Username != "" {
					t.Errorf("created user = %+v", u)
				}
				if f.hasPassword(r.User.ID) {
					t.Error("a created user has a password")
				}
				if f.count("SELECT count(*) FROM user_roles WHERE user_id = $1", r.User.ID) != 0 {
					t.Error("a created user has roles")
				}
			},
		},
		{
			name: "the name is cleaned and cut",
			claims: SocialClaims{Provider: "apple", Subject: "s1", Email: "new@example.com", EmailVerified: true,
				Name: "Gr\x00ace\n" + strings.Repeat("é", 300)},
			allowSignUp: true, wantOutcome: OutcomeCreated, wantHow: HowSignUp, wantIdentities: 1, wantUsers: 1,
			check: func(t *testing.T, f *socialFixture, r SocialResult) {
				name := f.get(r.User.ID).Name
				if !strings.HasPrefix(name, "Grace") || strings.ContainsAny(name, "\x00\n") || len([]rune(name)) != maxName {
					t.Errorf("name = %q (%d runes)", name, len([]rune(name)))
				}
			},
		},
		{
			name: "a deleted user never matches",
			setup: func(f *socialFixture) {
				u := f.user("ada@example.com", stateActive, true)
				if err := SetState(ctx, f.pool, "acme", u.ID, stateDeleted); err != nil {
					f.t.Fatal(err)
				}
			},
			claims: claims("ada@example.com"), allowSignUp: true,
			wantOutcome: OutcomeCreated, wantHow: HowSignUp, wantIdentities: 1, wantUsers: 2,
		},
		{
			name: "the same address in another tenant does not match",
			setup: func(f *socialFixture) {
				if _, err := CreateUser(ctx, f.pool, "globex", NewUser{Profile: Profile{Email: "ada@example.com"}, Password: "a long enough password"}); err != nil {
					f.t.Fatal(err)
				}
			},
			claims: claims("ada@example.com"), wantErr: ErrSocialSignUpDisabled,
		},
		{
			name: "subject too long", claims: SocialClaims{Provider: "google", Subject: strings.Repeat("s", 256), Email: "a@example.com", EmailVerified: true, HostedDomain: "example.com"},
			allowSignUp: true, wantErr: ErrInvalid,
		},
		{
			name: "no subject", claims: SocialClaims{Provider: "google", Email: "a@example.com", EmailVerified: true, HostedDomain: "example.com"},
			allowSignUp: true, wantErr: ErrInvalid,
		},
		{
			name: "unknown provider", claims: SocialClaims{Provider: "gitlab", Subject: "s", Email: "a@example.com", EmailVerified: true},
			allowSignUp: true, wantErr: ErrInvalid,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSocial(t)
			if c.setup != nil {
				c.setup(f)
			}
			r, err := ResolveSocial(ctx, f.pool, "acme", c.claims, c.allowSignUp)
			if c.wantErr != nil {
				if !errors.Is(err, c.wantErr) {
					t.Fatalf("err = %v, want %v", err, c.wantErr)
				}
			} else if err != nil {
				t.Fatal(err)
			} else {
				if r.Outcome != c.wantOutcome || r.How != c.wantHow || !r.IdentityID.Valid {
					t.Errorf("result = %+v", r)
				}
			}
			if got := f.count("SELECT count(*) FROM user_identities WHERE tenant_id = 'acme'"); got != c.wantIdentities {
				t.Errorf("identities = %d, want %d", got, c.wantIdentities)
			}
			if got := f.count("SELECT count(*) FROM users WHERE tenant_id = 'acme'"); got != c.wantUsers {
				t.Errorf("users = %d, want %d", got, c.wantUsers)
			}
			if c.check != nil && err == nil {
				c.check(t, f, r)
			}
		})
	}
}

func TestResolveSocialRefusesTheSystemRealm(t *testing.T) {
	f := newSocial(t)
	if _, err := ResolveSocial(ctx, f.pool, SystemTenant, claims("a@example.com"), true); !errors.Is(err, ErrInvalid) {
		t.Errorf("err = %v", err)
	}
	if f.count("SELECT count(*) FROM user_identities") != 0 {
		t.Error("an identity of the system realm")
	}
}

func TestResolveSocialKnownIdentityWinsOverTheAddress(t *testing.T) {
	f := newSocial(t)
	ada := f.user("ada@example.com", stateActive, true)
	grace := f.user("grace@example.com", stateActive, true)
	first, err := ResolveSocial(ctx, f.pool, "acme", SocialClaims{Provider: "google", Subject: "ada-sub", Email: "ada@example.com", EmailVerified: true, HostedDomain: "example.com"}, false)
	if err != nil || first.Outcome != OutcomeLinked || first.User.ID != ada.ID {
		t.Fatalf("link: %+v, %v", first, err)
	}
	// The address at the provider changed to the address of someone else, and is
	// not even verified any more: the subject decides.
	// In this order: the last one leaves the address of the identity empty.
	for _, step := range []struct {
		name string
		c    SocialClaims
	}{
		{"another address", SocialClaims{Provider: "google", Subject: "ada-sub", Email: "grace@example.com", EmailVerified: true, HostedDomain: "example.com"}},
		{"unverified", SocialClaims{Provider: "google", Subject: "ada-sub", Email: "grace@example.com", EmailVerified: false}},
		{"no address", SocialClaims{Provider: "google", Subject: "ada-sub"}},
	} {
		r, err := ResolveSocial(ctx, f.pool, "acme", step.c, false)
		if err != nil || r.Outcome != OutcomeSignedIn || r.User.ID != ada.ID || r.IdentityID != first.IdentityID || r.How != "" {
			t.Errorf("%s: %+v, %v", step.name, r, err)
		}
	}
	if f.count("SELECT count(*) FROM user_identities WHERE user_id = $1", grace.ID) != 0 {
		t.Error("the identity moved to another user")
	}
	// The sign-in is recorded, with the address of the provider as it was last time.
	var email *string
	var touched bool
	if err := f.pool.QueryRow(ctx, "SELECT email, last_sign_in_at > created_at FROM user_identities").Scan(&email, &touched); err != nil {
		t.Fatal(err)
	}
	if !touched || email != nil {
		t.Errorf("email = %v, touched = %v", email, touched)
	}
	// The same subject at another provider or in another tenant is another identity.
	r, err := ResolveSocial(ctx, f.pool, "acme", SocialClaims{Provider: "apple", Subject: "ada-sub", Email: "grace@example.com", EmailVerified: true}, false)
	if err != nil || r.User.ID != grace.ID || r.Outcome != OutcomeLinked {
		t.Errorf("apple: %+v, %v", r, err)
	}
	if _, err := ResolveSocial(ctx, f.pool, "globex", SocialClaims{Provider: "google", Subject: "ada-sub", Email: "ada@example.com", EmailVerified: true, HostedDomain: "example.com"}, false); !errors.Is(err, ErrSocialSignUpDisabled) {
		t.Errorf("another tenant: %v", err)
	}
}

func TestResolveSocialKnownIdentityOfAUserWhoCannotSignIn(t *testing.T) {
	f := newSocial(t)
	ada := f.user("ada@example.com", stateActive, true)
	if _, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), false); err != nil {
		t.Fatal(err)
	}
	f.exec("UPDATE users SET state = 'suspended' WHERE id = $1", ada.ID)
	if _, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), true); !errors.Is(err, ErrSocialUserNotUsable) {
		t.Errorf("suspended: %v", err)
	}
	if got := f.count("SELECT count(*) FROM users WHERE tenant_id = 'acme'"); got != 1 {
		t.Errorf("a second user was made: %d", got)
	}
}

// An account that was made with the address of a person, and never verified,
// is not safe: the one who made it knows its password and may hold sessions
// and a second factor. Linking an identity to it must take all of that away.
func TestResolveSocialCleansAnUnverifiedAccount(t *testing.T) {
	f := newSocial(t)
	victim := f.user("ada@example.com", stateActive, false)
	other := f.user("grace@example.com", stateActive, false)
	// What the attacker holds.
	f.exec("INSERT INTO sso_sessions (tenant_id, user_id, token_hash) VALUES ('acme', $1, 'a'), ('acme', $2, 'b')", victim.ID, other.ID)
	f.exec("INSERT INTO sessions (tenant_id, user_id, client_id) VALUES ('acme', $1, 'backend'), ('acme', $2, 'backend')", victim.ID, other.ID)
	f.exec("INSERT INTO totp_factors (tenant_id, user_id, secret, confirmed_at) VALUES ('acme', $1, 'x', now()), ('acme', $2, 'x', now())", victim.ID, other.ID)
	f.exec("INSERT INTO passkeys (tenant_id, user_id, credential_id, rp_id, name, credential) VALUES ('acme', $1, '\\x01', 'id.example.com', 'k', '{}'), ('acme', $2, '\\x02', 'id.example.com', 'k', '{}')", victim.ID, other.ID)
	f.exec("INSERT INTO mfa_enrolment_codes (tenant_id, user_id, source, code_hash, expires_at) VALUES ('acme', $1, 'email', 'x', now() + interval '1 hour'), ('acme', $2, 'email', 'x', now() + interval '1 hour')", victim.ID, other.ID)
	f.exec("INSERT INTO personal_access_tokens (id, tenant_id, user_id, name, secret_hash, scopes) VALUES ('aaaaaaaaaaaaaaaa', 'acme', $1, 'ci', sha256('a'::bytea), '{openid}'), ('bbbbbbbbbbbbbbbb', 'acme', $2, 'ci', sha256('b'::bytea), '{openid}')", victim.ID, other.ID)
	f.exec("INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('acme', $1, 'google', 'attacker-sub'), ('acme', $2, 'google', 'other-sub')", victim.ID, other.ID)
	tokens := onetime.New(f.pool)
	for _, user := range []User{victim, other} {
		for _, purpose := range []string{PurposePasswordReset, PurposeInvitation, "email_verification", PurposeMFAChallenge} {
			if _, err := tokens.Issue(ctx, onetime.Params{Tenant: "acme", Purpose: purpose, Subject: UUIDString(user.ID), TTL: time.Hour}); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.exec("INSERT INTO email_queue (tenant_id, id, user_id, kind, payload, expires_at) VALUES ('acme', 'm1', $1, 'verification', 'x', now() + interval '1 hour'), ('acme', 'm2', $1, 'notice_password_changed', 'x', now() + interval '1 hour')", victim.ID)

	r, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != OutcomeLinked || r.How != HowEmail || r.EmailVerifiedBefore || !r.PasswordCleared || !r.SessionsEnded || r.User.ID != victim.ID {
		t.Errorf("result = %+v", r)
	}
	u := f.get(victim.ID)
	if !u.EmailVerified || u.State != stateActive {
		t.Errorf("user = %+v", u)
	}
	if f.hasPassword(victim.ID) {
		t.Error("the password of the unverified account still works")
	}
	for name, query := range map[string]string{
		"open sessions":     "SELECT count(*) FROM sessions WHERE user_id = $1 AND ended_at IS NULL",
		"open sso sessions": "SELECT count(*) FROM sso_sessions WHERE user_id = $1 AND ended_at IS NULL",
		"second factors":    "SELECT count(*) FROM totp_factors WHERE user_id = $1",
		"passkeys":          "SELECT count(*) FROM passkeys WHERE user_id = $1",
		"personal tokens":   "SELECT count(*) FROM personal_access_tokens WHERE user_id = $1",
		"enrolment codes":   "SELECT count(*) FROM mfa_enrolment_codes WHERE user_id = $1",
		"one-time tokens":   "SELECT count(*) FROM one_time_tokens WHERE subject = $1::text",
		"mails with a link": "SELECT count(*) FROM email_queue WHERE user_id = $1 AND kind NOT LIKE 'notice\\_%'",
	} {
		arg := any(victim.ID)
		if strings.Contains(query, "subject") {
			arg = UUIDString(victim.ID)
		}
		if n := f.count(query, arg); n != 0 {
			t.Errorf("%s left: %d", name, n)
		}
	}
	// An identity that was linked before is gone; the one of this sign-in is
	// the only one left, and the identity of another user stays.
	if f.count("SELECT count(*) FROM user_identities WHERE subject = 'attacker-sub'") != 0 {
		t.Error("an identity that was linked before the clean-up is still linked")
	}
	if f.count("SELECT count(*) FROM user_identities WHERE user_id = $1", victim.ID) != 1 {
		t.Error("the identity of this sign-in is not the only one")
	}
	if f.count("SELECT count(*) FROM user_identities WHERE subject = 'other-sub'") != 1 {
		t.Error("the identity of another user was removed")
	}
	if f.count("SELECT count(*) FROM email_queue WHERE user_id = $1", victim.ID) != 1 {
		t.Error("the security notice was dropped")
	}
	// Nothing of another user changed.
	if !f.hasPassword(other.ID) || f.get(other.ID).EmailVerified {
		t.Error("another user was touched")
	}
	for name, query := range map[string]string{
		"sessions": "SELECT count(*) FROM sessions WHERE user_id = $1 AND ended_at IS NULL",
		"sso":      "SELECT count(*) FROM sso_sessions WHERE user_id = $1 AND ended_at IS NULL",
		"factors":  "SELECT count(*) FROM totp_factors WHERE user_id = $1",
		"codes":    "SELECT count(*) FROM mfa_enrolment_codes WHERE user_id = $1",
		"passkeys": "SELECT count(*) FROM passkeys WHERE user_id = $1",
		"tokens":   "SELECT count(*) FROM personal_access_tokens WHERE user_id = $1",
	} {
		if f.count(query, other.ID) != 1 {
			t.Errorf("%s of another user were touched", name)
		}
	}
	if f.count("SELECT count(*) FROM one_time_tokens WHERE subject = $1", UUIDString(other.ID)) != 4 {
		t.Error("tokens of another user were deleted")
	}

	// The second sign-in is a known identity and cleans nothing again.
	again, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), false)
	if err != nil || again.Outcome != OutcomeSignedIn || again.PasswordCleared || again.SessionsEnded {
		t.Errorf("again = %+v, %v", again, err)
	}
}

func TestResolveSocialTwoFirstSignInsRace(t *testing.T) {
	for range 3 {
		f := newSocial(t)
		const n = 8
		results := make([]SocialResult, n)
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				results[i], errs[i] = ResolveSocial(ctx, f.pool, "acme", claims("new@example.com"), true)
			})
		}
		wg.Wait()
		created := 0
		for i := range n {
			if errs[i] != nil {
				t.Fatalf("sign-in %d: %v", i, errs[i])
			}
			if results[i].Outcome == OutcomeCreated {
				created++
			}
			if results[i].User.ID != results[0].User.ID || results[i].IdentityID != results[0].IdentityID {
				t.Errorf("sign-in %d got another user or identity", i)
			}
		}
		if created != 1 {
			t.Errorf("%d sign-ins created the user", created)
		}
		if f.count("SELECT count(*) FROM users WHERE tenant_id = 'acme'") != 1 || f.count("SELECT count(*) FROM user_identities") != 1 {
			t.Error("more than one user or identity")
		}
	}
}

func TestResolveSocialRacesWithAnExistingAccount(t *testing.T) {
	f := newSocial(t)
	f.user("ada@example.com", stateActive, false)
	const n = 6
	results := make([]SocialResult, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { results[i], errs[i] = ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), false) })
	}
	wg.Wait()
	linked := 0
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("sign-in %d: %v", i, errs[i])
		}
		if results[i].Outcome == OutcomeLinked {
			linked++
			if !results[i].PasswordCleared {
				t.Error("the sign-in that linked did not clean up")
			}
		}
	}
	if linked != 1 || f.count("SELECT count(*) FROM user_identities") != 1 {
		t.Errorf("linked %d times", linked)
	}
}

func TestListIdentities(t *testing.T) {
	f := newSocial(t)
	ada := f.user("ada@example.com", stateActive, true)
	grace := f.user("grace@example.com", stateActive, true)
	if got, err := ListIdentities(ctx, f.pool, "acme", ada.ID); err != nil || len(got) != 0 {
		t.Fatalf("none yet: %v, %v", got, err)
	}
	for _, c := range []SocialClaims{
		{Provider: "google", Subject: "g1", Email: "ada@example.com", EmailVerified: true, HostedDomain: "example.com"},
		{Provider: "apple", Subject: "a1", Email: "ada@example.com", EmailVerified: true},
		{Provider: "google", Subject: "g2", Email: "grace@example.com", EmailVerified: true, HostedDomain: "example.com"},
	} {
		if _, err := ResolveSocial(ctx, f.pool, "acme", c, false); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ListIdentities(ctx, f.pool, "acme", ada.ID)
	if err != nil || len(got) != 2 {
		t.Fatalf("ListIdentities = %+v, %v", got, err)
	}
	if got[0].Provider != "google" || got[1].Provider != "apple" || got[0].Email != "ada@example.com" || !got[0].ID.Valid || got[0].CreatedAt.IsZero() || got[0].LastSignInAt.IsZero() {
		t.Errorf("identities = %+v", got)
	}
	if other, err := ListIdentities(ctx, f.pool, "acme", grace.ID); err != nil || len(other) != 1 {
		t.Errorf("grace: %+v, %v", other, err)
	}
	if _, err := ListIdentities(ctx, f.pool, "globex", ada.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("another tenant: %v", err)
	}
	if _, err := ListIdentities(ctx, f.pool, "acme", pgtype.UUID{Bytes: [16]byte{1}, Valid: true}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
}

func TestUnlinkIdentity(t *testing.T) {
	f := newSocial(t)
	// A person with a password may unlink the only identity.
	ada := f.user("ada@example.com", stateActive, true)
	r, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), false)
	if err != nil {
		t.Fatal(err)
	}
	grace := f.user("grace@example.com", stateActive, true)
	rg, err := ResolveSocial(ctx, f.pool, "acme", claims("grace@example.com"), false)
	if err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func() error{
		"another user's identity": func() error { return UnlinkIdentity(ctx, f.pool, "acme", ada.ID, rg.IdentityID) },
		"another tenant":          func() error { return UnlinkIdentity(ctx, f.pool, "globex", ada.ID, r.IdentityID) },
		"unknown identity": func() error {
			return UnlinkIdentity(ctx, f.pool, "acme", ada.ID, pgtype.UUID{Bytes: [16]byte{9}, Valid: true})
		},
		"unknown user": func() error {
			return UnlinkIdentity(ctx, f.pool, "acme", pgtype.UUID{Bytes: [16]byte{9}, Valid: true}, r.IdentityID)
		},
	} {
		if err := run(); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if f.count("SELECT count(*) FROM user_identities") != 2 {
		t.Fatal("a refused unlink removed something")
	}
	if err := UnlinkIdentity(ctx, f.pool, "acme", ada.ID, r.IdentityID); err != nil {
		t.Fatalf("unlink with a password: %v", err)
	}
	if err := UnlinkIdentity(ctx, f.pool, "acme", ada.ID, r.IdentityID); !errors.Is(err, ErrNotFound) {
		t.Errorf("unlink twice: %v", err)
	}

	// A user without a password keeps the last identity.
	f.exec("UPDATE users SET password_hash = NULL WHERE id = $1", grace.ID)
	if err := UnlinkIdentity(ctx, f.pool, "acme", grace.ID, rg.IdentityID); !errors.Is(err, ErrLastSignInMethod) {
		t.Errorf("last method: %v", err)
	}
	// With a second identity one can go, and then the other is the last.
	second, err := ResolveSocial(ctx, f.pool, "acme", SocialClaims{Provider: "apple", Subject: "g-apple", Email: "grace@example.com", EmailVerified: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := UnlinkIdentity(ctx, f.pool, "acme", grace.ID, rg.IdentityID); err != nil {
		t.Fatalf("one of two: %v", err)
	}
	if err := UnlinkIdentity(ctx, f.pool, "acme", grace.ID, second.IdentityID); !errors.Is(err, ErrLastSignInMethod) {
		t.Errorf("then the last: %v", err)
	}
	if f.count("SELECT count(*) FROM user_identities WHERE user_id = $1", grace.ID) != 1 {
		t.Error("the last identity is gone")
	}
}

// Two administrators who unlink the two identities of a user without a
// password at the same moment must not leave that user with no way in.
func TestUnlinkIdentityConcurrentlyKeepsOneWay(t *testing.T) {
	for range 5 {
		f := newSocial(t)
		user := f.user("ada@example.com", stateActive, true)
		var ids []pgtype.UUID
		for _, c := range []SocialClaims{
			{Provider: "google", Subject: "g", Email: "ada@example.com", EmailVerified: true, HostedDomain: "example.com"},
			{Provider: "apple", Subject: "a", Email: "ada@example.com", EmailVerified: true},
		} {
			r, err := ResolveSocial(ctx, f.pool, "acme", c, false)
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, r.IdentityID)
		}
		f.exec("UPDATE users SET password_hash = NULL WHERE id = $1", user.ID)
		errs := make([]error, 2)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() {
				<-start
				errs[i] = UnlinkIdentity(ctx, f.pool, "acme", user.ID, ids[i])
			})
		}
		close(start)
		wg.Wait()
		ok, last := 0, 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrLastSignInMethod):
				last++
			default:
				t.Fatalf("unexpected: %v", err)
			}
		}
		if ok != 1 || last != 1 {
			t.Fatalf("results %v: ok=%d last=%d", errs, ok, last)
		}
		if f.count("SELECT count(*) FROM user_identities WHERE user_id = $1", user.ID) != 1 {
			t.Fatal("the user has no identity left")
		}
	}
}

// The same, made certain: a transaction holds the row of the user, both unlinks
// have to wait for it, and only then do they run one after the other. An unlink
// that does not lock the row would not wait, and would see two identities.
func TestUnlinkIdentityWaitsForTheRowOfTheUser(t *testing.T) {
	f := newSocial(t)
	user := f.user("ada@example.com", stateActive, true)
	var ids []pgtype.UUID
	for _, c := range []SocialClaims{
		{Provider: "google", Subject: "g", Email: "ada@example.com", EmailVerified: true, HostedDomain: "example.com"},
		{Provider: "apple", Subject: "a", Email: "ada@example.com", EmailVerified: true},
	} {
		r, err := ResolveSocial(ctx, f.pool, "acme", c, false)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.IdentityID)
	}
	f.exec("UPDATE users SET password_hash = NULL WHERE id = $1", user.ID)
	holder, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if _, err := holder.Exec(ctx, "SELECT 1 FROM users WHERE id = $1 FOR UPDATE", user.ID); err != nil {
		t.Fatal(err)
	}
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = UnlinkIdentity(ctx, f.pool, "acme", user.ID, ids[i]) })
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.count("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()") < 2 {
		if time.Now().After(deadline) {
			_ = holder.Rollback(ctx)
			wg.Wait()
			t.Fatal("the unlinks do not wait for the row of the user")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	ok, last := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrLastSignInMethod):
			last++
		default:
			t.Fatalf("unexpected: %v", err)
		}
	}
	if ok != 1 || last != 1 || f.count("SELECT count(*) FROM user_identities WHERE user_id = $1", user.ID) != 1 {
		t.Fatalf("results %v: ok=%d last=%d", errs, ok, last)
	}
}

// A sign-in and an unlink of the same identity at the same moment: either the
// sign-in goes first and the unlink follows, or the identity is gone and the
// sign-in links again. Neither leaves a user without a way in, and neither fails.
func TestResolveSocialRacesWithUnlink(t *testing.T) {
	for range 5 {
		f := newSocial(t)
		user := f.user("ada@example.com", stateActive, true)
		r, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), false)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var signErr, unlinkErr error
		wg.Go(func() { _, signErr = ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), false) })
		wg.Go(func() { unlinkErr = UnlinkIdentity(ctx, f.pool, "acme", user.ID, r.IdentityID) })
		wg.Wait()
		if signErr != nil || unlinkErr != nil {
			t.Fatalf("sign-in: %v, unlink: %v", signErr, unlinkErr)
		}
		if n := f.count("SELECT count(*) FROM user_identities"); n > 1 {
			t.Fatalf("identities = %d", n)
		}
	}
}

func TestDeletingAUserRemovesTheIdentities(t *testing.T) {
	f := newSocial(t)
	ada := f.user("ada@example.com", stateActive, true)
	if _, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), false); err != nil {
		t.Fatal(err)
	}
	if err := SetState(ctx, f.pool, "acme", ada.ID, stateSuspended); err != nil {
		t.Fatal(err)
	}
	if f.count("SELECT count(*) FROM user_identities") != 1 {
		t.Error("suspending removed the identity: the user must keep it for later")
	}
	if err := SetState(ctx, f.pool, "acme", ada.ID, stateDeleted); err != nil {
		t.Fatal(err)
	}
	if f.count("SELECT count(*) FROM user_identities") != 0 {
		t.Error("a deleted user keeps the identity, with the address of the provider")
	}
	// The same person can come back, as a new user, if the tenant allows it.
	r, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), true)
	if err != nil || r.Outcome != OutcomeCreated || r.User.ID == ada.ID {
		t.Errorf("after deletion: %+v, %v", r, err)
	}
}

var _ = dbgen.New

// A replica of the previous release deletes a user without deleting the
// identities: the row is deleted, the address, the username and the password
// are gone, the identity stays. The person has to be able to come back.
func (f *socialFixture) leftByThePreviousRelease(email string) User {
	f.t.Helper()
	ada := f.user(email, stateActive, true)
	if _, err := ResolveSocial(ctx, f.pool, "acme", claims(email), false); err != nil {
		f.t.Fatal(err)
	}
	f.exec("UPDATE users SET state = 'deleted', email = NULL, username = NULL, password_hash = NULL, name = '', metadata = '{}' WHERE id = $1", ada.ID)
	if f.count("SELECT count(*) FROM user_identities WHERE user_id = $1", ada.ID) != 1 {
		f.t.Fatal("the identity should be left")
	}
	return ada
}

func TestResolveSocialIdentityOfADeletedUser(t *testing.T) {
	t.Run("sign-up allowed: a new user, the old identity is gone", func(t *testing.T) {
		f := newSocial(t)
		ada := f.leftByThePreviousRelease("ada@example.com")
		r, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), true)
		if err != nil || r.Outcome != OutcomeCreated || r.User.ID == ada.ID {
			t.Fatalf("%+v, %v", r, err)
		}
		if f.count("SELECT count(*) FROM user_identities WHERE user_id = $1", ada.ID) != 0 || f.count("SELECT count(*) FROM user_identities") != 1 {
			t.Error("the identity of the deleted user stayed")
		}
		// And the next sign-in is the plain sign-in of the new user.
		again, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), false)
		if err != nil || again.Outcome != OutcomeSignedIn || again.User.ID != r.User.ID {
			t.Errorf("second sign-in: %+v, %v", again, err)
		}
	})
	t.Run("sign-up off: refused as for anybody new, and not locked out", func(t *testing.T) {
		f := newSocial(t)
		f.leftByThePreviousRelease("ada@example.com")
		if _, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), false); !errors.Is(err, ErrSocialSignUpDisabled) {
			t.Fatalf("got %v, want sign-up disabled, not user not usable", err)
		}
		// An administrator creates the user later: the same person links to it.
		f.user("ada@example.com", stateActive, true)
		r, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), false)
		if err != nil || r.Outcome != OutcomeLinked || f.count("SELECT count(*) FROM user_identities") != 1 {
			t.Errorf("after the user was made again: %+v, %v", r, err)
		}
	})
	t.Run("a suspended user is still refused and keeps the identity", func(t *testing.T) {
		f := newSocial(t)
		ada := f.user("ada@example.com", stateActive, true)
		if _, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), false); err != nil {
			t.Fatal(err)
		}
		f.exec("UPDATE users SET state = 'suspended' WHERE id = $1", ada.ID)
		if _, err := ResolveSocial(ctx, f.pool, "acme", claims("ada@example.com"), true); !errors.Is(err, ErrSocialUserNotUsable) {
			t.Fatalf("got %v", err)
		}
		if f.count("SELECT count(*) FROM user_identities") != 1 {
			t.Error("the identity of a suspended user was removed")
		}
	})
}

func TestPurgeDeletedUserIdentities(t *testing.T) {
	f := newSocial(t)
	gone := f.leftByThePreviousRelease("gone@example.com")
	kept := f.user("kept@example.com", stateActive, true)
	suspended := f.user("sus@example.com", stateActive, true)
	for _, e := range []string{"kept@example.com", "sus@example.com"} {
		if _, err := ResolveSocial(ctx, f.pool, "acme", claims(e), false); err != nil {
			t.Fatal(err)
		}
	}
	f.exec("UPDATE users SET state = 'suspended' WHERE id = $1", suspended.ID)
	if err := PurgeDeletedUserIdentities(ctx, f.pool); err != nil {
		t.Fatal(err)
	}
	if f.count("SELECT count(*) FROM user_identities WHERE user_id = $1", gone.ID) != 0 {
		t.Error("the identity of the deleted user stayed")
	}
	if f.count("SELECT count(*) FROM user_identities WHERE user_id = ANY($1)", []pgtype.UUID{kept.ID, suspended.ID}) != 2 {
		t.Error("an identity of a user who is not deleted was removed")
	}
	if err := PurgeDeletedUserIdentities(ctx, f.pool); err != nil {
		t.Errorf("a second run: %v", err)
	}
}

func TestRevokeProviderIdentity(t *testing.T) {
	link := func(f *socialFixture, email, provider, sub string) {
		t.Helper()
		if _, err := ResolveSocial(ctx, f.pool, "acme", SocialClaims{Provider: provider, Subject: sub, Email: email, EmailVerified: true, HostedDomain: "example.com"}, false); err != nil {
			t.Fatal(err)
		}
	}
	session := func(f *socialFixture, user pgtype.UUID, idp string) {
		f.exec(`INSERT INTO sessions (tenant_id, user_id, client_id, amr, idp) VALUES ('acme', $1, 'backend', '{fed}', NULLIF($2, ''))`, user, idp)
	}
	t.Run("a user with a password keeps the account and the other sessions", func(t *testing.T) {
		f := newSocial(t)
		ada := f.user("ada@example.com", stateActive, true)
		link(f, "ada@example.com", "apple", "a-1")
		session(f, ada.ID, "apple")
		session(f, ada.ID, "")
		got, err := RevokeProviderIdentity(ctx, f.pool, "acme", "apple", "a-1", time.Time{})
		if err != nil || !got.Found || got.Suspended || got.User != ada.ID {
			t.Fatalf("revoked = %+v, %v", got, err)
		}
		if f.count("SELECT count(*) FROM user_identities") != 0 || f.count("SELECT count(*) FROM sessions WHERE ended_at IS NULL") != 1 || f.get(ada.ID).State != stateActive {
			t.Error("wrong result")
		}
		// Twice, and a person that is not known, change nothing.
		for _, sub := range []string{"a-1", "other"} {
			if got, err := RevokeProviderIdentity(ctx, f.pool, "acme", "apple", sub, time.Time{}); err != nil || got.Found {
				t.Errorf("%s: %+v, %v", sub, got, err)
			}
		}
	})
	t.Run("the last way to sign in suspends the user", func(t *testing.T) {
		f := newSocial(t)
		ada := f.user("ada@example.com", stateActive, true)
		link(f, "ada@example.com", "apple", "a-1")
		f.exec("UPDATE users SET password_hash = NULL WHERE id = $1", ada.ID)
		session(f, ada.ID, "")
		got, err := RevokeProviderIdentity(ctx, f.pool, "acme", "apple", "a-1", time.Time{})
		if err != nil || !got.Found || !got.Suspended {
			t.Fatalf("revoked = %+v, %v", got, err)
		}
		if f.get(ada.ID).State != stateSuspended || f.count("SELECT count(*) FROM sessions WHERE ended_at IS NULL") != 0 {
			t.Error("the user is not suspended with every session ended")
		}
	})
	t.Run("another identity of the user counts as a way in", func(t *testing.T) {
		f := newSocial(t)
		ada := f.user("ada@example.com", stateActive, true)
		link(f, "ada@example.com", "apple", "a-1")
		link(f, "ada@example.com", "google", "g-1")
		f.exec("UPDATE users SET password_hash = NULL WHERE id = $1", ada.ID)
		got, err := RevokeProviderIdentity(ctx, f.pool, "acme", "apple", "a-1", time.Time{})
		if err != nil || !got.Found || got.Suspended || f.get(ada.ID).State != stateActive {
			t.Fatalf("revoked = %+v, %v", got, err)
		}
	})
	t.Run("a tenant only touches its own", func(t *testing.T) {
		f := newSocial(t)
		f.user("ada@example.com", stateActive, true)
		link(f, "ada@example.com", "apple", "a-1")
		if got, err := RevokeProviderIdentity(ctx, f.pool, "globex", "apple", "a-1", time.Time{}); err != nil || got.Found {
			t.Fatalf("revoked = %+v, %v", got, err)
		}
		if f.count("SELECT count(*) FROM user_identities") != 1 {
			t.Error("an identity of another tenant went")
		}
	})
	t.Run("an identity that was linked after the event stays", func(t *testing.T) {
		f := newSocial(t)
		f.user("ada@example.com", stateActive, true)
		link(f, "ada@example.com", "apple", "a-1")
		got, err := RevokeProviderIdentity(ctx, f.pool, "acme", "apple", "a-1", time.Now().Add(-time.Hour))
		if err != nil || got.Found || !got.Stale || f.count("SELECT count(*) FROM user_identities") != 1 {
			t.Fatalf("revoked = %+v, %v", got, err)
		}
		// An event a little before the link is the one.
		if got, err := RevokeProviderIdentity(ctx, f.pool, "acme", "apple", "a-1", time.Now().Add(-time.Minute)); err != nil || !got.Found {
			t.Fatalf("revoked = %+v, %v", got, err)
		}
	})
	t.Run("the identity of a deleted user is only cleaned up", func(t *testing.T) {
		f := newSocial(t)
		f.leftByThePreviousRelease("ada@example.com")
		got, err := RevokeProviderIdentity(ctx, f.pool, "acme", "google", "sub-ada@example.com", time.Time{})
		if err != nil || got.Found || f.count("SELECT count(*) FROM user_identities") != 0 {
			t.Fatalf("revoked = %+v, %v", got, err)
		}
	})
}

// The reset link goes to an address that was never verified too, and using it
// verifies the address. Whoever made the account must not keep anything but
// what the person who holds the address sets: no token, passkey, second factor
// or linked identity. A verified account keeps all of it.
func TestResetPasswordCleansAnUnverifiedAccount(t *testing.T) {
	f := newSocial(t)
	unverified := f.user("ada@example.com", stateActive, false)
	verified := f.user("grace@example.com", stateActive, true)
	// The tenant keeps tokens over a password change: only the clean-up of an
	// unverified account may remove them.
	f.exec("UPDATE tenants SET personal_access_token_password_change = 'keep' WHERE id = 'acme'")
	tokens := onetime.New(f.pool)
	var links = map[pgtype.UUID]string{}
	for _, u := range []User{unverified, verified} {
		f.exec("INSERT INTO personal_access_tokens (id, tenant_id, user_id, name, secret_hash, scopes) VALUES ($2, 'acme', $1, 'ci', sha256(convert_to($2, 'UTF8')), '{openid}')", u.ID, strings.Repeat(string(rune('a'+len(links))), 16))
		f.exec("INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('acme', $1, 'google', $2)", u.ID, "sub-"+u.Email)
		f.exec("INSERT INTO totp_factors (tenant_id, user_id, secret, confirmed_at) VALUES ('acme', $1, 'x', now())", u.ID)
		f.exec("INSERT INTO passkeys (tenant_id, user_id, credential_id, rp_id, name, credential) VALUES ('acme', $1, $2, 'id.example.com', 'k', '{}')", u.ID, []byte(u.Email))
		token, err := tokens.Issue(ctx, onetime.Params{Tenant: "acme", Purpose: PurposePasswordReset, Subject: UUIDString(u.ID), TTL: time.Hour, Data: EmailAddressHash(u.Email)})
		if err != nil {
			t.Fatal(err)
		}
		links[u.ID] = token
	}
	for _, u := range []User{unverified, verified} {
		if _, err := ResetPassword(ctx, f.pool, "acme", links[u.ID], "a new password, long enough"); err != nil {
			t.Fatal(err)
		}
	}
	want := map[pgtype.UUID]int{unverified.ID: 0, verified.ID: 1}
	for id, n := range want {
		for name, table := range map[string]string{"tokens": "personal_access_tokens", "identities": "user_identities", "second factors": "totp_factors", "passkeys": "passkeys"} {
			if got := f.count("SELECT count(*) FROM "+table+" WHERE user_id = $1", id); got != n {
				t.Errorf("%s of %v: %d, want %d", name, id == unverified.ID, got, n)
			}
		}
		if !f.get(id).EmailVerified || !f.hasPassword(id) {
			t.Errorf("user %v: not verified or without a password", id == unverified.ID)
		}
	}
}
