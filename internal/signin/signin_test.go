package signin_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	"github.com/tugrahq/tugra/internal/oauth"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/token"
)

const publicURL = "https://id.example.com"

var discard = slog.New(slog.DiscardHandler)

func newUser(p directory.Profile, password string) directory.NewUser {
	return directory.NewUser{Profile: p, Password: password}
}

type fixture struct {
	url     string
	pool    *pgxpool.Pool
	secrets map[string]string // by client id
	ada     directory.User
}

// newFixture serves tenant acme, which has the user ada, and tenant globex.
// Backend clients: "backend" may sign users in, "worker" and "web" may not.
func newFixture(t *testing.T) fixture {
	t.Helper()
	ctx := context.Background()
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
	f := fixture{pool: pool, secrets: map[string]string{}}
	for _, tenant := range []string{"acme", "globex"} {
		must(directory.CreateTenant(ctx, pool, tenant, tenant))
	}
	client := func(c directory.Client) {
		t.Helper()
		must(directory.CreateClient(ctx, pool, "acme", c))
		if !c.Public {
			secret := directory.NewSecret()
			_, err := directory.AddClientSecret(ctx, pool, "acme", c.ID, secret)
			must(err)
			f.secrets[c.ID] = secret
		}
	}
	client(directory.Client{ID: "backend", Audience: "billing-api", Grants: []string{directory.GrantDirectSignIn}})
	client(directory.Client{ID: "off", Grants: []string{directory.GrantDirectSignIn}, Disabled: true})
	client(directory.Client{ID: "worker", Grants: []string{directory.GrantClientCredentials}})
	client(directory.Client{ID: "spa", Public: true, Grants: []string{directory.GrantAuthorizationCode}})

	user := func(tenant string, u directory.NewUser) directory.User {
		t.Helper()
		created, err := directory.CreateUser(ctx, pool, tenant, u)
		must(err)
		return created
	}
	f.ada = user("acme", newUser(directory.Profile{Email: "ada@acme.com", Username: "ada", Name: "Ada Lovelace"}, "correct horse battery"))
	user("acme", newUser(directory.Profile{Email: "grace@acme.com"}, "another long password"))
	user("globex", newUser(directory.Profile{Email: "ada@acme.com"}, "globex long password"))
	must(directory.CreatePermission(ctx, pool, "acme", "invoice:read"))
	must(directory.CreateRole(ctx, pool, "acme", directory.Role{ID: "accountant", Permissions: []string{"invoice:read"}}))
	must(directory.AssignRole(ctx, pool, "acme", f.ada.ID, "accountant"))

	box, err := encrypt.New(make([]byte, 32))
	must(err)
	store := keys.NewStore(pool, box)
	issuer := token.NewIssuer(store)
	srv := httptest.NewServer(server.Handler(server.Options{
		Ready: pool.Ping, PublicURL: publicURL, PublicKeys: store.Public,
		Token:  oauth.NewTokenEndpoint(pool, issuer, discard).Serve,
		SignIn: signin.NewEndpoint(pool, issuer, discard).Serve,
	}, discard))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

type response struct {
	status int
	header http.Header
	raw    string
	body   map[string]any
}

type request struct {
	path, client, secret string
	method, contentType  string
	body                 string
}

func login(login, password string) string {
	b, _ := json.Marshal(map[string]string{"login": login, "password": password})
	return string(b)
}

func (f fixture) send(t *testing.T, r request) response {
	t.Helper()
	if r.path == "" {
		r.path = "/t/acme/sign-in"
	}
	if r.method == "" {
		r.method = http.MethodPost
	}
	if r.contentType == "" {
		r.contentType = "application/json"
	}
	req, err := http.NewRequest(r.method, f.url+r.path, strings.NewReader(r.body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", r.contentType)
	if r.client != "" {
		req.SetBasicAuth(url.QueryEscape(r.client), url.QueryEscape(r.secret))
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
	out := response{status: res.StatusCode, header: res.Header, raw: string(raw)}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

// backend signs a user in as the backend client.
func (f fixture) backend(t *testing.T, body string) response {
	t.Helper()
	return f.send(t, request{client: "backend", secret: f.secrets["backend"], body: body})
}

func (f fixture) sessions(t *testing.T, open bool) int {
	t.Helper()
	query := "SELECT count(*) FROM sessions"
	if open {
		query += " WHERE ended_at IS NULL"
	}
	var n int
	if err := f.pool.QueryRow(context.Background(), query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f fixture) jwks(t *testing.T, realm string) jose.JSONWebKeySet {
	t.Helper()
	res, err := http.Get(f.url + realm + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(res.Body).Decode(&set); err != nil {
		t.Fatal(err)
	}
	return set
}

func TestSignIn(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"ada@acme.com", "ADA@acme.com ", "ada", "Ada"} {
		res := f.backend(t, login(name, "correct horse battery"))
		if res.status != http.StatusOK || res.body["status"] != "authenticated" || res.body["token_type"] != "Bearer" ||
			res.body["expires_in"] != float64(600) {
			t.Fatalf("%q: %d %s", name, res.status, res.raw)
		}
	}
	if f.sessions(t, true) != 4 {
		t.Fatalf("%d open sessions, want one per sign-in", f.sessions(t, true))
	}

	res := f.backend(t, login("ada", "correct horse battery"))
	if res.header.Get("Cache-Control") != "no-store" || res.body["refresh_token"] != nil {
		t.Errorf("headers %v body %s", res.header, res.raw)
	}
	access := res.body["access_token"].(string)
	header, err := base64.RawURLEncoding.DecodeString(strings.Split(access, ".")[0])
	if err != nil || !strings.Contains(string(header), `"typ":"at+jwt"`) {
		t.Errorf("header %s", header)
	}
	parsed, err := jwt.ParseSigned(access, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	var registered jwt.Claims
	var claims map[string]any
	if err := parsed.Claims(f.jwks(t, "/t/acme"), &registered, &claims); err != nil {
		t.Fatal(err)
	}
	if err := registered.Validate(jwt.Expected{Issuer: publicURL + "/t/acme", AnyAudience: jwt.Audience{"billing-api"}, Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	var sid string
	err = f.pool.QueryRow(context.Background(),
		"SELECT id::text FROM sessions WHERE tenant_id = 'acme' AND user_id = $1 AND client_id = 'backend' ORDER BY created_at DESC LIMIT 1", f.ada.ID).Scan(&sid)
	if err != nil {
		t.Fatal(err)
	}
	list := func(name string) []any { l, _ := claims[name].([]any); return l }
	want := map[string]any{
		"sub": f.ada.Subject(), "client_id": "backend", "sid": sid, "email": "ada@acme.com",
		"preferred_username": "ada", "name": "Ada Lovelace",
	}
	for name, value := range want {
		if claims[name] != value {
			t.Errorf("%s = %v, want %v", name, claims[name], value)
		}
	}
	if !slices.Equal(list("roles"), []any{"accountant"}) || !slices.Equal(list("permissions"), []any{"invoice:read"}) ||
		claims["jti"] == "" || claims["scope"] != nil || claims["exp"].(float64)-claims["iat"].(float64) != 600 {
		t.Errorf("claims %v", claims)
	}

	// Claims a user does not have are left out.
	res = f.backend(t, login("grace@acme.com", "another long password"))
	other, _ := jwt.ParseSigned(res.body["access_token"].(string), []jose.SignatureAlgorithm{jose.RS256})
	claims = nil
	if err := other.Claims(f.jwks(t, "/t/acme"), &claims); err != nil {
		t.Fatal(err)
	}
	if claims["preferred_username"] != nil || claims["name"] != nil || len(list("roles")) != 0 {
		t.Errorf("claims %v", claims)
	}
}

func TestSignInRefusals(t *testing.T) {
	f := newFixture(t)
	good := login("ada", "correct horse battery")
	ctx := context.Background()
	for name, state := range map[string]string{"suspended": "suspended", "deleted": "deleted"} {
		u, err := directory.CreateUser(ctx, f.pool, "acme", newUser(directory.Profile{Username: name}, "long enough password"))
		if err != nil {
			t.Fatal(err)
		}
		if err := directory.SetState(ctx, f.pool, "acme", u.ID, state); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := directory.CreateUser(ctx, f.pool, "acme", newUser(directory.Profile{Username: "invited"}, "")); err != nil {
		t.Fatal(err)
	}
	backend := func(body string) request {
		return request{client: "backend", secret: f.secrets["backend"], body: body}
	}
	with := func(r request, change func(*request)) request { change(&r); return r }

	for name, c := range map[string]struct {
		request
		status int
		error  string
	}{
		"wrong password":      {backend(login("ada", "wrong")), 401, "invalid_credentials"},
		"unknown user":        {backend(login("nobody", "correct horse battery")), 401, "invalid_credentials"},
		"suspended":           {backend(login("suspended", "long enough password")), 401, "invalid_credentials"},
		"deleted":             {backend(login("deleted", "long enough password")), 401, "invalid_credentials"},
		"invited":             {backend(login("invited", "")), 400, "invalid_request"},
		"invited with guess":  {backend(login("invited", "guess")), 401, "invalid_credentials"},
		"user of globex":      {backend(login("ada@acme.com", "globex long password")), 401, "invalid_credentials"},
		"malformed email":     {backend(login("@acme.com", "correct horse battery")), 401, "invalid_credentials"},
		"no login":            {backend(login("", "correct horse battery")), 400, "invalid_request"},
		"no password":         {backend(login("ada", "")), 400, "invalid_request"},
		"password too long":   {backend(login("ada", strings.Repeat("a", 1025))), 400, "invalid_request"},
		"not JSON":            {backend("login=ada"), 400, "invalid_request"},
		"wrong content type":  {with(backend(good), func(r *request) { r.contentType = "text/plain" }), 400, "invalid_request"},
		"body too large":      {backend(login("ada", strings.Repeat("a", 20_000))), 400, "invalid_request"},
		"two documents":       {backend(good + good), 400, "invalid_request"},
		"wrong client secret": {with(backend(good), func(r *request) { r.secret = "nope" }), 401, "invalid_client"},
		"unknown client":      {with(backend(good), func(r *request) { r.client = "ghost" }), 401, "invalid_client"},
		"disabled client":     {request{client: "off", secret: f.secrets["off"], body: good}, 401, "invalid_client"},
		"public client":       {request{client: "spa", body: good}, 401, "invalid_client"},
		"no client":           {request{body: good}, 401, "invalid_client"},
		"grant not held":      {request{client: "worker", secret: f.secrets["worker"], body: good}, 403, "unauthorized_client"},
		"client of acme at globex": {with(backend(login("ada@acme.com", "globex long password")), func(r *request) { r.path = "/t/globex/sign-in" }),
			401, "invalid_client"},
	} {
		res := f.send(t, c.request)
		if res.status != c.status || res.body["error"] != c.error || res.body["access_token"] != nil {
			t.Errorf("%s: %d %s", name, res.status, res.raw)
		}
		if res.header.Get("Cache-Control") != "no-store" || res.header.Get("Content-Type") != "application/json" {
			t.Errorf("%s: headers %v", name, res.header)
		}
		if challenge := c.error == "invalid_client"; challenge != (res.header.Get("WWW-Authenticate") != "") {
			t.Errorf("%s: WWW-Authenticate %q", name, res.header.Get("WWW-Authenticate"))
		}
	}
	if n := f.sessions(t, false); n != 0 {
		t.Errorf("%d sessions after refused sign-ins", n)
	}

	// An unknown user and a wrong password are indistinguishable.
	a := f.send(t, backend(login("ada", "wrong")))
	b := f.send(t, backend(login("nobody", "wrong")))
	if a.raw != b.raw || a.status != b.status {
		t.Errorf("%q differs from %q", a.raw, b.raw)
	}
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		if res := f.send(t, request{method: method, path: "/t/acme/sign-in"}); res.status != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d", method, res.status)
		}
	}
}

func TestSystemRealm(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := directory.CreateClient(ctx, f.pool, directory.SystemTenant, directory.Client{ID: "panel", Grants: []string{directory.GrantDirectSignIn}}); err != nil {
		t.Fatal(err)
	}
	secret := directory.NewSecret()
	if _, err := directory.AddClientSecret(ctx, f.pool, directory.SystemTenant, "panel", secret); err != nil {
		t.Fatal(err)
	}
	if _, err := directory.CreateUser(ctx, f.pool, directory.SystemTenant, newUser(directory.Profile{Username: "root"}, "system long password")); err != nil {
		t.Fatal(err)
	}
	res := f.send(t, request{path: "/system/sign-in", client: "panel", secret: secret, body: login("root", "system long password")})
	token, _ := res.body["access_token"].(string)
	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || res.status != http.StatusOK {
		t.Fatalf("%d %s %v", res.status, res.raw, err)
	}
	var claims jwt.Claims
	if err := parsed.Claims(f.jwks(t, "/system"), &claims); err != nil || claims.Issuer != publicURL+"/system" || claims.Audience[0] != "panel" {
		t.Errorf("%v %+v", err, claims)
	}
	// The system realm has its own users.
	if res := f.send(t, request{path: "/system/sign-in", client: "panel", secret: secret, body: login("ada", "correct horse battery")}); res.status != 401 {
		t.Errorf("a user of acme signed in to the system realm: %d", res.status)
	}
}

func TestSuspendingEndsSessions(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.backend(t, login("ada", "correct horse battery"))
	f.backend(t, login("grace@acme.com", "another long password"))
	if err := directory.SetState(ctx, f.pool, "acme", f.ada.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	if f.sessions(t, true) != 1 {
		t.Errorf("%d open sessions, want the one of the other user", f.sessions(t, true))
	}
	if _, err := directory.StartSession(ctx, f.pool, "acme", f.ada.ID, "backend"); err == nil {
		t.Error("a suspended user got a session")
	}
}

func TestSignInFailureShowsNoDetails(t *testing.T) {
	f := newFixture(t)
	f.pool.Close()
	res := f.backend(t, login("ada", "correct horse battery"))
	if res.status != 500 || res.body["error"] != "server_error" || res.body["error_description"] != nil || bytes.Contains([]byte(res.raw), []byte("pool")) {
		t.Errorf("%d %s", res.status, res.raw)
	}
}
