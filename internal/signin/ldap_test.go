package signin_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/ldapauth"
	"github.com/tugrahq/tugra/internal/ldapauth/ldaptest"
	"github.com/tugrahq/tugra/internal/password"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/signin"
)

const (
	ldapBase = "ou=people,dc=example,dc=com"
	ldapSvc  = "cn=svc,dc=example,dc=com"
)

type ldapFixture struct {
	pool  *pgxpool.Pool
	auth  *signin.Authenticator
	store *ldapauth.Store
	srv   *ldaptest.Server
	ctx   context.Context
}

func newLDAPFixture(t *testing.T) *ldapFixture {
	t.Helper()
	ctx := context.Background()
	logger := slog.New(slog.DiscardHandler)
	pool, err := db.Open(ctx, dbtest.New(t), logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateTenant(ctx, pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	box, err := encrypt.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	srv := ldaptest.New(t, ldaptest.LDAPS)
	srv.Add(ldapSvc, "svc-pass", nil)
	person := func(uid, mail, name, uuid, pass string) {
		srv.Add("uid="+uid+","+ldapBase, pass, map[string][]string{
			"mail": {mail}, "displayName": {name}, "entryUUID": {uuid}, "uid": {uid}, "objectClass": {"person"},
		})
	}
	person("lin", "lin@acme.com", "Lin L", "aaaaaaaa-0000-0000-0000-000000000001", "lin-pass")
	person("mo", "mo@acme.com", "Mo M", "aaaaaaaa-0000-0000-0000-000000000002", "mo-pass")
	person("ada", "ada@acme.com", "Ada A", "aaaaaaaa-0000-0000-0000-000000000003", "ada-ldap-pass")

	policy, _ := egress.ParsePolicy(nil, true)
	client := ldapauth.NewClient(ldapauth.Options{Policy: policy})
	store := ldapauth.NewStore(pool, box, client.CheckReachable)
	auth := signin.NewAuthenticator(pool, ratelimit.New(pool, box.Derive("ratelimit")), logger).
		WithLDAP(signin.LDAPOptions{Store: store, Client: client, Audit: audit.NewRecorder(pool, logger)})
	f := &ldapFixture{pool: pool, auth: auth, store: store, srv: srv, ctx: ctx}
	f.configure(func(*ldapauth.Settings) {})
	return f
}

// configure writes the settings of acme: the fake server, signing up allowed,
// changed by edit.
func (f *ldapFixture) configure(edit func(*ldapauth.Settings)) {
	s := ldapauth.Settings{
		Enabled: true, URL: f.srv.URL(), CACert: f.srv.CA(), BindDN: ldapSvc, BindPassword: "svc-pass",
		UserBase: ldapBase, UserFilter: "(&(objectClass=person)(mail={login}))", AllowSignUp: true,
	}
	edit(&s)
	if err := f.store.Put(f.ctx, "acme", s); err != nil {
		panic(err)
	}
}

var ldapIP = netip.MustParseAddr("192.0.2.77")

func (f *ldapFixture) signIn(login, secret string) (directory.User, error) {
	return f.auth.Authenticate(f.ctx, "acme", login, secret, ldapIP)
}

func (f *ldapFixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(f.ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *ldapFixture) localUser(t *testing.T, email, pass string) directory.User {
	t.Helper()
	u, err := directory.CreateUser(f.ctx, f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: email}, Password: pass})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (f *ldapFixture) activate(t *testing.T, id pgtype.UUID) {
	t.Helper()
	if _, err := f.pool.Exec(f.ctx, "UPDATE users SET state = 'active', email_verified = true WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
}

func TestLDAPSignInCreatesTheUserOnce(t *testing.T) {
	f := newLDAPFixture(t)
	user, err := f.signIn("lin@acme.com", "lin-pass")
	if err != nil {
		t.Fatal(err)
	}
	if user.Email != "lin@acme.com" || user.Name != "Lin L" || user.State != "active" {
		t.Fatalf("user %+v", user)
	}
	// No password of the person is stored anywhere.
	if f.count(t, "SELECT count(*) FROM users WHERE id = $1 AND password_hash IS NULL", user.ID) != 1 {
		t.Fatal("the user has a password hash")
	}
	if f.count(t, "SELECT count(*) FROM user_identities WHERE provider = 'ldap' AND subject = 'aaaaaaaa-0000-0000-0000-000000000001' AND issuer = ''") != 1 {
		t.Fatal("the identity is not linked as ldap")
	}
	again, err := f.signIn("lin@acme.com", "lin-pass")
	if err != nil || again.ID != user.ID {
		t.Fatalf("second sign-in: %v %v", again.ID, err)
	}
	// The person logs in by username? The filter says mail only, so no.
	if _, err := f.signIn("lin", "lin-pass"); !errors.Is(err, signin.ErrBadCredentials) {
		t.Fatalf("a username that the filter does not search for: %v", err)
	}
	// Audit: the user and the identity, with no address, DN or subject.
	events, err := audit.List(f.ctx, f.pool, "acme", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, e := range events {
		seen[e.Action]++
		if e.Details["via"] == "ldap" || e.Details["idp"] == "ldap" {
			dump := fmt.Sprint(e.Details)
			for _, secret := range []string{"lin@acme.com", "aaaaaaaa", "uid=lin", "lin-pass"} {
				if strings.Contains(dump, secret) {
					t.Errorf("event %s holds %q: %s", e.Action, secret, dump)
				}
			}
		}
	}
	if seen["user.create"] != 1 || seen["identity.link"] != 1 {
		t.Fatalf("audit events %v: one user.create and one identity.link, and no more for the second sign-in", seen)
	}
}

func TestLDAPSignUpOffRefusesNewPeople(t *testing.T) {
	f := newLDAPFixture(t)
	f.configure(func(s *ldapauth.Settings) { s.AllowSignUp = false })
	if _, err := f.signIn("lin@acme.com", "lin-pass"); !errors.Is(err, signin.ErrBadCredentials) {
		t.Fatalf("got %v", err)
	}
	if f.count(t, "SELECT count(*) FROM users WHERE tenant_id = 'acme'") != 0 {
		t.Fatal("a user was created")
	}
}

func TestLDAPDefaultRolesGoToNewUsersOnly(t *testing.T) {
	f := newLDAPFixture(t)
	if err := directory.CreateRole(f.ctx, f.pool, "acme", directory.Role{ID: "staff", Name: "Staff"}); err != nil {
		t.Fatal(err)
	}
	f.configure(func(s *ldapauth.Settings) { s.DefaultRoles = []string{"staff"} })
	user, err := f.signIn("lin@acme.com", "lin-pass")
	if err != nil {
		t.Fatal(err)
	}
	if f.count(t, "SELECT count(*) FROM user_roles WHERE user_id = $1 AND role_id = 'staff'", user.ID) != 1 {
		t.Fatal("the new user has no default role")
	}
}

func TestLocalPasswordUsersDoNotUseTheDirectory(t *testing.T) {
	f := newLDAPFixture(t)
	ada := f.localUser(t, "ada@acme.com", "local password one")
	before := f.srv.Connections()
	if got, err := f.signIn("ada@acme.com", "local password one"); err != nil || got.ID != ada.ID {
		t.Fatalf("local password: %v", err)
	}
	// Her password in the directory does not work for the local account.
	if _, err := f.signIn("ada@acme.com", "ada-ldap-pass"); !errors.Is(err, signin.ErrBadCredentials) {
		t.Fatalf("directory password of a local user: %v", err)
	}
	if f.srv.Connections() != before {
		t.Fatalf("the server was asked %d times for a person with a local password", f.srv.Connections()-before)
	}
}

func TestLDAPFirstLinksByAddressAndKeepsTheLocalPasswordAsSecondChance(t *testing.T) {
	f := newLDAPFixture(t)
	ada := f.localUser(t, "ada@acme.com", "local password one")
	f.activate(t, ada.ID)
	// First without link_by_email: the account exists and the directory may not take it.
	f.configure(func(s *ldapauth.Settings) { s.LDAPFirst = true })
	if _, err := f.signIn("ada@acme.com", "ada-ldap-pass"); !errors.Is(err, signin.ErrBadCredentials) {
		t.Fatalf("directory password without link_by_email: %v", err)
	}
	if got, err := f.signIn("ada@acme.com", "local password one"); err != nil || got.ID != ada.ID {
		t.Fatalf("the local password stays the second chance: %v", err)
	}
	f.configure(func(s *ldapauth.Settings) {
		s.LDAPFirst, s.LinkByEmail, s.AllowedDomains = true, true, []string{"acme.com"}
	})
	got, err := f.signIn("ada@acme.com", "ada-ldap-pass")
	if err != nil || got.ID != ada.ID {
		t.Fatalf("directory password with link_by_email: %v", err)
	}
	if f.count(t, "SELECT count(*) FROM user_identities WHERE user_id = $1 AND provider = 'ldap'", ada.ID) != 1 {
		t.Fatal("not linked")
	}
	if got, err := f.signIn("ada@acme.com", "local password one"); err != nil || got.ID != ada.ID {
		t.Fatalf("local password after the link: %v", err)
	}
}

func TestLDAPNeverLinksAPrivilegedUserByAddress(t *testing.T) {
	f := newLDAPFixture(t)
	ada := f.localUser(t, "ada@acme.com", "local password one")
	f.activate(t, ada.ID)
	if err := directory.CreateRole(f.ctx, f.pool, "acme", directory.Role{ID: "root", Name: "Root", Permissions: []string{"tugra:settings:read"}}); err != nil {
		t.Fatal(err)
	}
	if err := directory.AssignRole(f.ctx, f.pool, "acme", ada.ID, "root"); err != nil {
		t.Fatal(err)
	}
	f.configure(func(s *ldapauth.Settings) {
		s.LDAPFirst, s.LinkByEmail, s.AllowedDomains = true, true, []string{"acme.com"}
	})
	if _, err := f.signIn("ada@acme.com", "ada-ldap-pass"); !errors.Is(err, signin.ErrBadCredentials) {
		t.Fatalf("a directory password took over a user with a permission of Tugra: %v", err)
	}
	if f.count(t, "SELECT count(*) FROM user_identities WHERE provider = 'ldap'") != 0 {
		t.Fatal("linked")
	}
}

func TestLDAPLinksAnInvitedUserByAddress(t *testing.T) {
	f := newLDAPFixture(t)
	invited := f.localUser(t, "lin@acme.com", "") // invited, no password
	f.configure(func(s *ldapauth.Settings) { s.LinkByEmail, s.AllowedDomains = true, []string{"acme.com"} })
	got, err := f.signIn("lin@acme.com", "lin-pass")
	if err != nil || got.ID != invited.ID || got.State != "active" {
		t.Fatalf("%+v %v", got, err)
	}
}

// Every reason that a person is not let in has the same answer, and costs the
// time of one password check, like a wrong local password.
func TestLDAPFailuresAreAllAWrongPassword(t *testing.T) {
	f := newLDAPFixture(t)
	if _, err := f.signIn("lin@acme.com", "lin-pass"); err != nil { // the user exists now
		t.Fatal(err)
	}
	_ = directory.Decoy(f.ctx, "warm up")
	cases := map[string]struct{ login, secret string }{
		"wrong password":    {"lin@acme.com", "not the password"},
		"not in directory":  {"nobody@acme.com", "lin-pass"},
		"filter injection":  {"*", "lin-pass"},
		"no password":       {"lin@acme.com", ""},
		"unknown username":  {"zed", "lin-pass"},
		"long login":        {strings.Repeat("a", 400) + "@acme.com", "lin-pass"},
		"control character": {"lin@acme.com\x00", "lin-pass"},
	}
	for name, c := range cases {
		before := password.Computed()
		if _, err := f.signIn(c.login, c.secret); !errors.Is(err, signin.ErrBadCredentials) {
			t.Errorf("%s: %v", name, err)
		}
		if got := password.Computed() - before; name != "long login" && got != 1 && name != "no password" {
			t.Errorf("%s: %d hashes computed, want the one of the decoy", name, got)
		}
	}
	// The server being down is the same answer.
	f.configure(func(s *ldapauth.Settings) { s.URL = strings.Replace(s.URL, f.srv.Addr(), "127.0.0.1:1", 1) })
	if _, err := f.signIn("lin@acme.com", "lin-pass"); !errors.Is(err, signin.ErrBadCredentials) {
		t.Errorf("server down: %v", err)
	}
}

func TestLDAPDisabledPersonCannotSignInAnymore(t *testing.T) {
	f := newLDAPFixture(t)
	if _, err := f.signIn("lin@acme.com", "lin-pass"); err != nil {
		t.Fatal(err)
	}
	f.srv.Remove("uid=lin," + ldapBase)
	if _, err := f.signIn("lin@acme.com", "lin-pass"); !errors.Is(err, signin.ErrBadCredentials) {
		t.Fatalf("removed from the directory: %v", err)
	}
	// Turned off, the server is not asked at all.
	f.configure(func(s *ldapauth.Settings) { s.Enabled = false })
	before := f.srv.Connections()
	if _, err := f.signIn("mo@acme.com", "mo-pass"); !errors.Is(err, signin.ErrBadCredentials) {
		t.Fatalf("directory off: %v", err)
	}
	if f.srv.Connections() != before {
		t.Fatal("a disabled configuration was used")
	}
}

func TestLDAPSuspendedUserCannotSignIn(t *testing.T) {
	f := newLDAPFixture(t)
	user, err := f.signIn("lin@acme.com", "lin-pass")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, "UPDATE users SET state = 'suspended' WHERE id = $1", user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.signIn("lin@acme.com", "lin-pass"); !errors.Is(err, signin.ErrBadCredentials) {
		t.Fatalf("suspended: %v", err)
	}
}

func TestLDAPAttemptsCountAgainstTheLockout(t *testing.T) {
	f := newLDAPFixture(t)
	var limited *ratelimit.LimitedError
	attempts := 0
	for ; attempts < 30; attempts++ {
		_, err := f.signIn("lin@acme.com", fmt.Sprintf("wrong %d", attempts))
		if errors.As(err, &limited) {
			break
		}
	}
	if limited == nil {
		t.Fatal("30 wrong passwords did not lock the login")
	}
	// The right password does not get through a lockout, and the server is not asked.
	before := f.srv.Connections()
	if _, err := f.signIn("lin@acme.com", "lin-pass"); !errors.As(err, &limited) {
		t.Fatalf("during the lockout: %v", err)
	}
	if f.srv.Connections() != before {
		t.Fatal("the server was asked during a lockout")
	}
}

func TestAuthenticateLocalNeverAsksTheDirectory(t *testing.T) {
	f := newLDAPFixture(t)
	before := f.srv.Connections()
	if _, err := f.auth.AuthenticateLocal(f.ctx, "acme", "lin@acme.com", "lin-pass", ldapIP); !errors.Is(err, signin.ErrBadCredentials) {
		t.Fatal(err)
	}
	if f.srv.Connections() != before {
		t.Fatal("asked")
	}
}

func TestLDAPOnlyUserKeepsTheIdentityAsItsLastWayToSignIn(t *testing.T) {
	f := newLDAPFixture(t)
	user, err := f.signIn("lin@acme.com", "lin-pass")
	if err != nil {
		t.Fatal(err)
	}
	identities, err := directory.ListIdentities(f.ctx, f.pool, "acme", user.ID)
	if err != nil || len(identities) != 1 || identities[0].Provider != "ldap" {
		t.Fatalf("%+v %v", identities, err)
	}
	if err := directory.UnlinkIdentity(f.ctx, f.pool, "acme", user.ID, identities[0].ID); !errors.Is(err, directory.ErrLastSignInMethod) {
		t.Fatalf("unlinking the only way to sign in: %v", err)
	}
	// With a password beside it, the identity can go.
	if err := directory.SetPassword(f.ctx, f.pool, "acme", user.ID, "a long local password"); err != nil {
		t.Fatal(err)
	}
	if err := directory.UnlinkIdentity(f.ctx, f.pool, "acme", user.ID, identities[0].ID); err != nil {
		t.Fatal(err)
	}
}

func TestLDAPIsNotUsedForTheSystemRealm(t *testing.T) {
	f := newLDAPFixture(t)
	before := f.srv.Connections()
	if _, err := f.auth.Authenticate(f.ctx, directory.SystemTenant, "lin@acme.com", "lin-pass", ldapIP); !errors.Is(err, signin.ErrBadCredentials) {
		t.Fatal(err)
	}
	if f.srv.Connections() != before {
		t.Fatal("the system realm asked a directory")
	}
}
