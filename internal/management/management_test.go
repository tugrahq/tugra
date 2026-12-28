package management_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/management"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/token"
)

const (
	acmeURL   = "https://id.example.com/t/acme"
	systemURL = "https://id.example.com/system"
)

var ctx = context.Background()

type fixture struct {
	pool     *pgxpool.Pool
	store    *keys.Store
	issuer   *token.Issuer
	sessions *session.Service
	auth     *management.Authenticator
	ada      directory.User
	client   directory.Client // ops: management_api, role "operator"
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	discard := slog.New(slog.DiscardHandler)
	pool, err := db.Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.Migrate(ctx, pool))
	for _, tenant := range []string{"acme", "globex"} {
		must(directory.CreateTenant(ctx, pool, tenant, tenant))
	}
	must(directory.CreatePermission(ctx, pool, "acme", "invoice:read"))
	must(directory.CreateRole(ctx, pool, "acme", directory.Role{ID: "operator", Permissions: []string{"tugra:users:read", "tugra:users:write", "invoice:read"}}))
	f := fixture{pool: pool}
	f.client = directory.Client{ID: "ops", Grants: []string{directory.GrantClientCredentials, directory.GrantDirectSignIn}, ManagementAPI: true}
	must(directory.CreateClient(ctx, pool, "acme", f.client))
	must(directory.AssignClientRole(ctx, pool, "acme", "ops", "operator"))
	f.ada, err = directory.CreateUser(ctx, pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "ada@acme.com"}, Password: "correct horse battery"})
	must(err)
	must(directory.AssignRole(ctx, pool, "acme", f.ada.ID, "operator"))

	box, err := encrypt.New(make([]byte, 32))
	must(err)
	f.store = keys.NewStore(pool, box)
	f.issuer = token.NewIssuer(f.store)
	f.sessions = session.NewService(pool, box, f.issuer)
	f.auth = management.NewAuthenticator(pool, f.store, discard)
	return f
}

// clientToken is what the client gets from client_credentials for audience.
func (f fixture) clientToken(t *testing.T, audience string) string {
	t.Helper()
	access, err := directory.ClientAccess(ctx, f.pool, "acme", "ops")
	if err != nil {
		t.Fatal(err)
	}
	signed, err := f.issuer.Access(ctx, "acme", acmeURL, token.Access{
		Subject: "ops", Audience: audience, ClientID: "ops", Roles: access.Roles, Permissions: access.Permissions,
	})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// userToken signs ada in through the client for audience.
func (f fixture) userToken(t *testing.T, audience string) string {
	t.Helper()
	tokens, err := f.sessions.Start(ctx, "acme", acmeURL, f.ada, f.client, audience)
	if err != nil {
		t.Fatal(err)
	}
	return tokens.Access
}

func (f fixture) call(t *testing.T, realm, issuer, bearer, permission string) (int, string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	_, ok := f.auth.Authorize(w, r, realm, issuer, permission)
	if ok != (w.Code == http.StatusOK) {
		t.Fatalf("ok = %v with status %d", ok, w.Code)
	}
	return w.Code, w.Body.String()
}

func (f fixture) status(t *testing.T, bearer, permission string) int {
	t.Helper()
	code, _ := f.call(t, "acme", acmeURL, bearer, permission)
	return code
}

// sign signs claims like Tugra does, with the key of tenant, for tests of tokens
// that Tugra would never issue.
func (f fixture) sign(t *testing.T, tenant, typ string, claims map[string]any) string {
	t.Helper()
	key, err := f.store.Signing(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	return signWith(t, key.Private, key.ID, typ, claims)
}

func signWith(t *testing.T, key *rsa.PrivateKey, kid, typ string, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", kid))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func validClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss": acmeURL, "sub": "ops", "aud": "tugra", "client_id": "ops", "jti": "x",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	}
}

func TestOnlyTheManagementAudienceIsAccepted(t *testing.T) {
	f := newFixture(t)
	for name, bearer := range map[string]string{
		"client, management audience": f.clientToken(t, "tugra"),
		"user, management audience":   f.userToken(t, "tugra"),
	} {
		if code := f.status(t, bearer, "tugra:users:read"); code != http.StatusOK {
			t.Errorf("%s: %d", name, code)
		}
	}
	for name, bearer := range map[string]string{
		"client, own audience": f.clientToken(t, "ops"),
		"user, own audience":   f.userToken(t, "ops"),
	} {
		if code := f.status(t, bearer, "tugra:users:read"); code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, code)
		}
	}
}

func TestTokenForAnotherAudienceCannotUseTheManagementAPI(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	claims := func(change func(map[string]any)) string {
		c := validClaims(now)
		change(c)
		return f.sign(t, "acme", "at+jwt", c)
	}
	for name, bearer := range map[string]string{
		"other audience":          claims(func(c map[string]any) { c["aud"] = "billing-api" }),
		"two audiences":           claims(func(c map[string]any) { c["aud"] = []string{"tugra", "billing-api"} }),
		"no audience":             claims(func(c map[string]any) { delete(c, "aud") }),
		"audience in other case":  claims(func(c map[string]any) { c["aud"] = "Tugra" }),
		"other issuer":            claims(func(c map[string]any) { c["iss"] = systemURL }),
		"expired":                 claims(func(c map[string]any) { c["exp"] = now.Add(-time.Minute).Unix() }),
		"no expiry":               claims(func(c map[string]any) { delete(c, "exp") }),
		"not yet valid":           claims(func(c map[string]any) { c["nbf"] = now.Add(time.Hour).Unix() }),
		"no subject":              claims(func(c map[string]any) { delete(c, "sub") }),
		"signed by another key":   signWith(t, mustKey(t), "unknown", "at+jwt", validClaims(now)),
		"not an access token":     f.sign(t, "acme", "JWT", validClaims(now)),
		"id token style, no type": f.sign(t, "acme", "", validClaims(now)),
		"signed by another realm": f.sign(t, "globex", "at+jwt", validClaims(now)),
		"client id differs":       claims(func(c map[string]any) { c["client_id"] = "other" }),
		"garbage":                 "not.a.token",
		"empty":                   "",
	} {
		if code := f.status(t, bearer, "tugra:users:read"); code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, code)
		}
	}
	// The control: the same claims, unchanged, are accepted.
	if code := f.status(t, f.sign(t, "acme", "at+jwt", validClaims(now)), "tugra:users:read"); code != http.StatusOK {
		t.Errorf("control: %d", code)
	}
}

func mustKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestAlgNoneAndTamperedTokensAreRefused(t *testing.T) {
	f := newFixture(t)
	good := f.clientToken(t, "tugra")
	parts := strings.Split(good, ".")
	none := "eyJhbGciOiJub25lIiwidHlwIjoiYXQrand0In0." + parts[1] + "."
	tampered := parts[0] + "." + strings.Replace(parts[1], parts[1][10:12], "AA", 1) + "." + parts[2]
	for name, bearer := range map[string]string{"alg none": none, "tampered payload": tampered, "no signature": parts[0] + "." + parts[1]} {
		if code := f.status(t, bearer, "tugra:users:read"); code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, code)
		}
	}
}

func TestMissingOrMalformedAuthorization(t *testing.T) {
	f := newFixture(t)
	good := f.clientToken(t, "tugra")
	for name, header := range map[string]string{"none": "", "basic": "Basic " + good, "lower case scheme": "bearer " + good, "no scheme": good} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if header != "" {
			r.Header.Set("Authorization", header)
		}
		w := httptest.NewRecorder()
		if _, ok := f.auth.Authorize(w, r, "acme", acmeURL, "tugra:users:read"); ok || w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, w.Code)
		}
		if w.Header().Get("WWW-Authenticate") == "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers %v", name, w.Header())
		}
	}
}

func TestPermissionsComeFromTheDatabase(t *testing.T) {
	f := newFixture(t)
	bearer := f.clientToken(t, "tugra")
	if code := f.status(t, bearer, "tugra:users:write"); code != http.StatusOK {
		t.Fatalf("before: %d", code)
	}
	// Not in the token and not held now: forbidden, not unauthenticated.
	code, body := f.call(t, "acme", acmeURL, bearer, "tugra:roles:write")
	var answer map[string]string
	if err := json.Unmarshal([]byte(body), &answer); err != nil || code != http.StatusForbidden || answer["error"] != "insufficient_permission" {
		t.Errorf("%d %s", code, body)
	}

	// Taking the role away works at once, though the token still lists it.
	if err := directory.RemoveClientRole(ctx, f.pool, "acme", "ops", "operator"); err != nil {
		t.Fatal(err)
	}
	if code := f.status(t, bearer, "tugra:users:write"); code != http.StatusForbidden {
		t.Errorf("after the role is removed: %d", code)
	}
	// Adding a permission works at once too, though the token does not list it.
	if err := directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "auditor", Permissions: []string{"tugra:audit:read"}}); err != nil {
		t.Fatal(err)
	}
	if err := directory.AssignClientRole(ctx, f.pool, "acme", "ops", "auditor"); err != nil {
		t.Fatal(err)
	}
	if code := f.status(t, bearer, "tugra:audit:read"); code != http.StatusOK {
		t.Errorf("after a role is added: %d", code)
	}
}

func TestPermissionsOfAUserFollowTheirRoles(t *testing.T) {
	f := newFixture(t)
	bearer := f.userToken(t, "tugra")
	if err := directory.RemoveRole(ctx, f.pool, "acme", f.ada.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	if code := f.status(t, bearer, "tugra:users:read"); code != http.StatusForbidden {
		t.Errorf("after the role is removed: %d", code)
	}
}

func TestClientInGoodStandingOnly(t *testing.T) {
	f := newFixture(t)
	bearer := f.clientToken(t, "tugra")
	change := func(c directory.Client) {
		t.Helper()
		if err := directory.UpdateClient(ctx, f.pool, "acme", c); err != nil {
			t.Fatal(err)
		}
	}
	disabled := f.client
	disabled.Disabled = true
	change(disabled)
	if code := f.status(t, bearer, "tugra:users:read"); code != http.StatusUnauthorized {
		t.Errorf("disabled: %d", code)
	}
	noAccess := f.client
	noAccess.ManagementAPI = false
	change(noAccess)
	if code := f.status(t, bearer, "tugra:users:read"); code != http.StatusUnauthorized {
		t.Errorf("without management_api: %d", code)
	}
	change(f.client)
	if code := f.status(t, bearer, "tugra:users:read"); code != http.StatusOK {
		t.Errorf("restored: %d", code)
	}
	if err := directory.DeleteClient(ctx, f.pool, "acme", "ops"); err != nil {
		t.Fatal(err)
	}
	if code := f.status(t, bearer, "tugra:users:read"); code != http.StatusUnauthorized {
		t.Errorf("deleted: %d", code)
	}
}

func TestUserInGoodStandingOnly(t *testing.T) {
	f := newFixture(t)
	signedOut := f.userToken(t, "tugra")
	suspended := f.userToken(t, "tugra")
	tokens, err := f.sessions.Start(ctx, "acme", acmeURL, f.ada, f.client, "tugra")
	if err != nil {
		t.Fatal(err)
	}
	claims := func(bearer string) map[string]any {
		parsed, err := jwt.ParseSigned(bearer, []jose.SignatureAlgorithm{jose.RS256})
		if err != nil {
			t.Fatal(err)
		}
		var c map[string]any
		if err := parsed.UnsafeClaimsWithoutVerification(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err := f.sessions.End(ctx, "acme", f.client, claims(signedOut)["sid"].(string)); err != nil {
		t.Fatal(err)
	}
	if code := f.status(t, signedOut, "tugra:users:read"); code != http.StatusUnauthorized {
		t.Errorf("after sign-out: %d", code)
	}
	if code := f.status(t, tokens.Access, "tugra:users:read"); code != http.StatusOK {
		t.Errorf("another session of the user: %d", code)
	}
	if err := directory.SetState(ctx, f.pool, "acme", f.ada.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	for name, bearer := range map[string]string{"suspended": suspended, "other session": tokens.Access} {
		if code := f.status(t, bearer, "tugra:users:read"); code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, code)
		}
	}
}

func TestUserTokenNeedsASessionAndAUser(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	for name, change := range map[string]func(map[string]any){
		"no session": func(c map[string]any) { c["sub"] = directory.UUIDString(f.ada.ID); delete(c, "client_id") },
		"session unknown": func(c map[string]any) {
			c["sub"] = directory.UUIDString(f.ada.ID)
			c["sid"] = "7d6a3b1e-0000-4000-8000-000000000000"
		},
		"session malformed":     func(c map[string]any) { c["sub"] = directory.UUIDString(f.ada.ID); c["sid"] = "nope" },
		"subject malformed":     func(c map[string]any) { c["sub"] = "ada"; c["sid"] = "7d6a3b1e-0000-4000-8000-000000000000" },
		"client with a session": func(c map[string]any) { c["sid"] = "7d6a3b1e-0000-4000-8000-000000000000" },
	} {
		c := validClaims(now)
		change(c)
		if code := f.status(t, f.sign(t, "acme", "at+jwt", c), "tugra:users:read"); code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, code)
		}
	}
}

func TestTokensCarryManagementPermissionsOnlyForTheirAudience(t *testing.T) {
	f := newFixture(t)
	permissions := func(bearer string) []string {
		parsed, err := jwt.ParseSigned(bearer, []jose.SignatureAlgorithm{jose.RS256})
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			Permissions []string `json:"permissions"`
		}
		if err := parsed.UnsafeClaimsWithoutVerification(&c); err != nil {
			t.Fatal(err)
		}
		return c.Permissions
	}
	for name, bearer := range map[string]string{"client": f.clientToken(t, "ops"), "user": f.userToken(t, "ops")} {
		if got := permissions(bearer); !slices.Equal(got, []string{"invoice:read"}) {
			t.Errorf("%s token for the application: %v", name, got)
		}
	}
	for name, bearer := range map[string]string{"client": f.clientToken(t, "tugra"), "user": f.userToken(t, "tugra")} {
		if got := permissions(bearer); !slices.Equal(got, []string{"tugra:users:read", "tugra:users:write"}) {
			t.Errorf("%s token for the management API: %v", name, got)
		}
	}
}

func TestManagementTokenOfAUserHasNoRefreshToken(t *testing.T) {
	f := newFixture(t)
	client := f.client
	client.Grants = append(slices.Clone(client.Grants), directory.GrantRefreshToken)
	if err := directory.UpdateClient(ctx, f.pool, "acme", client); err != nil {
		t.Fatal(err)
	}
	for audience, want := range map[string]bool{"tugra": false, "ops": true} {
		tokens, err := f.sessions.Start(ctx, "acme", acmeURL, f.ada, client, audience)
		if err != nil {
			t.Fatal(err)
		}
		if (tokens.Refresh != "") != want {
			t.Errorf("audience %s: refresh token %v, want %v", audience, tokens.Refresh != "", want)
		}
	}
	// A refresh gives the client's own audience, never the management one.
	tokens, err := f.sessions.Start(ctx, "acme", acmeURL, f.ada, client, "ops")
	if err != nil {
		t.Fatal(err)
	}
	refreshed, err := f.sessions.Refresh(ctx, "acme", acmeURL, client, tokens.Refresh)
	if err != nil {
		t.Fatal(err)
	}
	if code := f.status(t, refreshed.Access, "tugra:users:read"); code != http.StatusUnauthorized {
		t.Errorf("refreshed token: %d", code)
	}
}

func TestSystemRealm(t *testing.T) {
	f := newFixture(t)
	if err := directory.CreateClient(ctx, f.pool, directory.SystemTenant, directory.Client{ID: "automation", Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}); err != nil {
		t.Fatal(err)
	}
	signed, err := f.issuer.Access(ctx, directory.SystemTenant, systemURL, token.Access{Subject: "automation", Audience: "tugra", ClientID: "automation"})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+signed)
	p, err := f.auth.Authenticate(ctx, directory.SystemTenant, systemURL, r)
	if err != nil {
		t.Fatal(err)
	}
	// A system caller holds every permission without any role, and reaches every tenant.
	if !p.System() || !p.Has("tugra:settings:write") || !p.CanAccessTenant("acme") || !p.CanAccessTenant("globex") {
		t.Errorf("%+v", p)
	}
	// The same token is no good in a tenant.
	if code := f.status(t, signed, "tugra:users:read"); code != http.StatusUnauthorized {
		t.Errorf("system token in a tenant: %d", code)
	}
}

func TestATenantCallerReachesOnlyItsTenant(t *testing.T) {
	f := newFixture(t)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+f.clientToken(t, "tugra"))
	p, err := f.auth.Authenticate(ctx, "acme", acmeURL, r)
	if err != nil {
		t.Fatal(err)
	}
	if p.System() || !p.CanAccessTenant("acme") || p.CanAccessTenant("globex") || p.CanAccessTenant(directory.SystemTenant) {
		t.Errorf("%+v", p)
	}
	if !p.Has("tugra:users:read") || p.Has("tugra:roles:write") {
		t.Errorf("%+v", p)
	}
}

func TestDatabaseFailureIsAServerError(t *testing.T) {
	f := newFixture(t)
	bearer := f.clientToken(t, "tugra")
	f.pool.Close()
	if code := f.status(t, bearer, "tugra:users:read"); code != http.StatusInternalServerError {
		t.Errorf("%d", code)
	}
}

// The escalation rules of docs/architecture.md.

func tenantCaller(permissions ...string) management.Principal {
	return management.Principal{Realm: "acme", Permissions: permissions}
}

func TestEscalationRulesForRoles(t *testing.T) {
	caller := tenantCaller("tugra:roles:write", "tugra:users:read")
	for name, c := range map[string]struct {
		caller        management.Principal
		before, after []string
		want          error
	}{
		"create a role with a permission the caller holds": {caller, nil, []string{"tugra:users:read"}, nil},
		"create a role with one the caller lacks":          {caller, nil, []string{"tugra:users:write"}, management.ErrEscalation},
		"change a role by adding one the caller lacks":     {caller, []string{"tugra:users:read"}, []string{"tugra:users:read", "tugra:clients:write"}, management.ErrEscalation},
		"change a role by removing one the caller lacks":   {caller, []string{"tugra:users:read", "tugra:clients:write"}, []string{"tugra:users:read"}, management.ErrEscalation},
		"delete a role that holds one the caller lacks":    {caller, []string{"tugra:audit:read"}, nil, management.ErrEscalation},
		"assign or remove a role the caller may not hold":  {caller, []string{"tugra:roles:read"}, []string{"tugra:roles:read"}, management.ErrEscalation},
		"assign a role the caller holds all of":            {caller, []string{"tugra:users:read"}, []string{"tugra:users:read"}, nil},
		"application permissions are free":                 {tenantCaller("tugra:roles:write"), []string{"invoice:read"}, []string{"invoice:read", "invoice:write", "x:y"}, nil},
		"a role without permissions is free":               {tenantCaller("tugra:roles:write"), nil, nil, nil},
		"a caller with no tugra: permission, application":  {tenantCaller(), nil, []string{"invoice:read"}, nil},
		"a system administrator holds them all":            {management.Principal{Realm: directory.SystemTenant}, []string{"tugra:audit:read"}, []string{"tugra:settings:write"}, nil},
	} {
		if err := c.caller.MayHandleRole(c.before, c.after); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestEscalationRuleForUsersAndClients(t *testing.T) {
	caller := tenantCaller("tugra:users:write", "tugra:users:read")
	for name, c := range map[string]struct {
		caller management.Principal
		held   []string
		want   error
	}{
		"a subject that holds only what the caller holds": {caller, []string{"tugra:users:read"}, nil},
		"a subject that holds one the caller lacks":       {caller, []string{"tugra:users:read", "tugra:clients:write"}, management.ErrEscalation},
		"a subject with application permissions only":     {caller, []string{"invoice:read"}, nil},
		"a subject without permissions":                   {caller, nil, nil},
		"a system administrator":                          {management.Principal{Realm: directory.SystemTenant}, []string{"tugra:audit:read"}, nil},
	} {
		if err := c.caller.MayManageSubject(c.held); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestOnlyASystemAdministratorChangesAClientWithManagementAccess(t *testing.T) {
	tenant := tenantCaller("tugra:clients:write", "tugra:users:read")
	system := management.Principal{Realm: directory.SystemTenant}
	plain := management.ClientState{Permissions: []string{"invoice:read"}}
	api := management.ClientState{ManagementAPI: true}
	viaRole := management.ClientState{Permissions: []string{"tugra:users:read"}}
	login := management.ClientState{LoginURL: true}
	loginClient := management.ClientState{LoginClient: true}
	for name, c := range map[string]struct {
		caller        management.Principal
		before, after management.ClientState
		want          error
	}{
		"an ordinary client":                  {tenant, plain, plain, nil},
		"create an ordinary client":           {tenant, management.ClientState{}, plain, nil},
		"a client with management_api":        {tenant, api, api, management.ErrSystemOnly},
		"turn management_api on":              {tenant, plain, api, management.ErrSystemOnly},
		"turn management_api off":             {tenant, api, plain, management.ErrSystemOnly},
		"delete a client with management_api": {tenant, api, management.ClientState{}, management.ErrSystemOnly},
		"a tugra: permission through a role":  {tenant, viaRole, viaRole, management.ErrSystemOnly},
		"give a client a tugra: role":         {tenant, plain, viaRole, management.ErrSystemOnly},
		"a client with a login_url":           {tenant, login, login, management.ErrSystemOnly},
		"set a login_url":                     {tenant, plain, login, management.ErrSystemOnly},
		"remove a login_url":                  {tenant, login, plain, management.ErrSystemOnly},
		"delete a client with a login_url":    {tenant, login, management.ClientState{}, management.ErrSystemOnly},
		"create a client with a login_url":    {tenant, management.ClientState{}, login, management.ErrSystemOnly},
		"system, with a login_url":            {system, plain, login, nil},
		"a login_client":                      {tenant, loginClient, loginClient, management.ErrSystemOnly},
		"delete a login_client":               {tenant, loginClient, management.ClientState{}, management.ErrSystemOnly},
		"system, with a login_client":         {system, loginClient, loginClient, nil},
		"system, with management_api":         {system, api, api, nil},
		"system, turn management_api on":      {system, plain, api, nil},
	} {
		if err := c.caller.MayChangeClient(c.before, c.after); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

// A user token is as good as the client that it came through: it is refused once
// the client may not use the management API, like a token of the client itself.
func TestUserTokenFollowsItsClient(t *testing.T) {
	for name, change := range map[string]func(*directory.Client){
		"disabled":              func(c *directory.Client) { c.Disabled = true },
		"management api is off": func(c *directory.Client) { c.ManagementAPI = false },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			bearer := f.userToken(t, directory.ManagementAudience)
			if code, body := f.call(t, "acme", acmeURL, bearer, "tugra:users:read"); code != http.StatusOK {
				t.Fatalf("before the change: %d %s", code, body)
			}
			client := f.client
			change(&client)
			if err := directory.UpdateClient(ctx, f.pool, "acme", client); err != nil {
				t.Fatal(err)
			}
			if code, body := f.call(t, "acme", acmeURL, bearer, "tugra:users:read"); code != http.StatusUnauthorized {
				t.Fatalf("after the change: %d %s, want 401", code, body)
			}
		})
	}
}
