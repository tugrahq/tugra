package scim_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/management"
	"github.com/tugrahq/tugra/internal/pat"
	"github.com/tugrahq/tugra/internal/scim"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/token"
)

const publicURL = "https://id.example.com"

var ctx = context.Background()

type fixture struct {
	pool *pgxpool.Pool
	url  string
	// Tokens for the management audience: "scim" and "readonly" are clients of
	// acme, "plain" a management client of acme without SCIM permissions,
	// "other" a SCIM client of globex and "system" a client of the system realm.
	scim, readonly, plain, other, system string
	issuer                               *token.Issuer
	invited                              *invitations
	ops                                  *operations
}

type invitations struct {
	mu    sync.Mutex
	users []directory.User
}

func (i *invitations) invite(_ context.Context, _ string, u directory.User) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.users = append(i.users, u)
	return nil
}

func (i *invitations) emails() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	var out []string
	for _, u := range i.users {
		out = append(out, u.Email)
	}
	return out
}

type operations struct {
	mu   sync.Mutex
	seen []string
}

func (o *operations) observe(resource, operation, result string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.seen = append(o.seen, resource+"/"+operation+"/"+result)
}

func (o *operations) has(s string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, v := range o.seen {
		if v == s {
			return true
		}
	}
	return false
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
	client := func(tenant, id, role string, permissions ...string) {
		t.Helper()
		must(directory.CreateRole(ctx, pool, tenant, directory.Role{ID: role, Permissions: permissions}))
		must(directory.CreateClient(ctx, pool, tenant, directory.Client{ID: id, Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))
		must(directory.AssignClientRole(ctx, pool, tenant, id, role))
	}
	client("acme", "scim", "scim-role", scim.PermissionRead, scim.PermissionWrite)
	client("acme", "readonly", "readonly-role", scim.PermissionRead)
	client("acme", "plain", "plain-role", "tugra:users:read", "tugra:users:write")
	client("globex", "other", "other-role", scim.PermissionRead, scim.PermissionWrite)
	must(directory.CreateClient(ctx, pool, directory.SystemTenant, directory.Client{ID: "automation", Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))

	box, err := encrypt.New(make([]byte, 32))
	must(err)
	store := keys.NewStore(pool, box)
	f := fixture{pool: pool, issuer: token.NewIssuer(store), invited: &invitations{}, ops: &operations{}}
	auth := management.NewAuthenticator(pool, store, discard)
	// Tokens are accepted by the management API, and SCIM still refuses them.
	auth.AcceptPersonalTokens(pat.NewService(pat.Options{Pool: pool, Logger: discard}))
	handler := scim.New(scim.Options{
		Pool: pool, Authenticator: auth, PublicURL: publicURL,
		Audit: audit.NewRecorder(pool, discard), Logger: discard, Invite: f.invited.invite, Observe: f.ops.observe,
	}).Handler()
	srv := httptest.NewServer(server.Handler(server.Options{Ready: pool.Ping, PublicURL: publicURL, PublicKeys: store.Public, SCIM: handler}, discard))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	f.scim, f.readonly, f.plain = f.token(t, "acme", "scim"), f.token(t, "acme", "readonly"), f.token(t, "acme", "plain")
	f.other, f.system = f.token(t, "globex", "other"), f.token(t, directory.SystemTenant, "automation")
	return f
}

func (f fixture) token(t *testing.T, realm, client string) string {
	t.Helper()
	issuer := publicURL + "/t/" + realm
	if realm == directory.SystemTenant {
		issuer = publicURL + "/system"
	}
	signed, err := f.issuer.Access(ctx, realm, issuer, token.Access{Subject: client, Audience: "tugra", ClientID: client})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

type reply struct {
	status int
	header http.Header
	raw    string
	body   map[string]any
}

// do calls the endpoint of acme. A body that is not a string is sent as JSON.
func (f fixture) do(t *testing.T, bearer, method, path string, body any) reply {
	t.Helper()
	return f.doAt(t, bearer, method, "/t/acme/scim/v2"+path, "application/scim+json", body)
}

func (f fixture) doAt(t *testing.T, bearer, method, path, contentType string, body any) reply {
	t.Helper()
	var payload io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		payload = strings.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		payload = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, f.url+path, payload)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := reply{status: res.StatusCode, header: res.Header, raw: string(raw)}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (r reply) str(key string) string {
	s, _ := r.body[key].(string)
	return s
}

func (r reply) wantStatus(t *testing.T, status int) reply {
	t.Helper()
	if r.status != status {
		t.Fatalf("status %d, want %d: %s", r.status, status, r.raw)
	}
	return r
}

func (r reply) wantError(t *testing.T, status int, scimType string) {
	t.Helper()
	r.wantStatus(t, status)
	if r.str("scimType") != scimType || r.str("status") != strconv.Itoa(status) {
		t.Errorf("error %q status %q, want %q %d: %s", r.str("scimType"), r.str("status"), scimType, status, r.raw)
	}
	if schemas, _ := r.body["schemas"].([]any); len(schemas) != 1 || schemas[0] != "urn:ietf:params:scim:api:messages:2.0:Error" {
		t.Errorf("an error has the SCIM error schema: %s", r.raw)
	}
}

func (f fixture) create(t *testing.T, body any) reply {
	t.Helper()
	return f.do(t, f.scim, "POST", "/Users", body).wantStatus(t, 201)
}

// user reads a user of acme through the directory, which says what is stored.
func (f fixture) user(t *testing.T, id string) directory.User {
	t.Helper()
	u, err := directory.GetUser(ctx, f.pool, "acme", mustUUID(t, id))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestSCIMRefusesPersonalAccessTokens(t *testing.T) {
	f := newFixture(t)
	settings := directory.DefaultSettings
	settings.PersonalTokens = directory.PersonalTokensOn
	if err := directory.UpdateSettings(ctx, f.pool, "acme", settings); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "provisioner", Permissions: []string{scim.PermissionRead, scim.PermissionWrite}}); err != nil {
		t.Fatal(err)
	}
	user, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "pat@acme.example"}, Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.AssignRole(ctx, f.pool, "acme", user.ID, "provisioner"); err != nil {
		t.Fatal(err)
	}
	id, secret, text := pat.Generate()
	if _, err := directory.CreatePersonalToken(ctx, f.pool, "acme", user.ID, id, pat.Hash(secret), directory.NewPersonalToken{Name: "scim", Scopes: []string{scim.PermissionRead, scim.PermissionWrite}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	// A token that the management API takes is not a credential of an identity source.
	if r := f.do(t, text, "GET", "/Users", nil); r.status != 401 {
		t.Errorf("a personal access token at SCIM: %d %s", r.status, r.raw)
	}
	if r := f.do(t, f.scim, "GET", "/Users", nil); r.status != 200 {
		t.Errorf("the client: %d %s", r.status, r.raw)
	}
}
