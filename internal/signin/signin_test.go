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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/enrolcode/enrolcodetest"
	"github.com/tugrahq/tugra/internal/idp/idptest"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/notice/noticetest"
	"github.com/tugrahq/tugra/internal/oauth"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/suspicious"
	"github.com/tugrahq/tugra/internal/token"
	"github.com/tugrahq/tugra/internal/totp"
	"github.com/tugrahq/tugra/internal/totp/totptest"
)

const publicURL = "https://id.example.com"

// syncBuffer collects what the server logs.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newUser(p directory.Profile, password string) directory.NewUser {
	return directory.NewUser{Profile: p, Password: password}
}

type fixture struct {
	url     string
	pool    *pgxpool.Pool
	secrets map[string]string // by client id
	ada     directory.User

	sessionService *session.Service
	factors        *totp.Store
	inbox          *noticetest.Inbox
	kit            *enrolcodetest.Kit
	logs           *syncBuffer
	// fake is the provider of the native sign-in, idps the settings of acme.
	fake *idptest.Fake
	idps *idpstore.Store
	// observed are the results that the native sign-in counted.
	observed *observed
	// passkeys is the store of the passkey sign-in.
	passkeys *passkey.Store
}

// newFixture serves tenant acme, which has the user ada, and tenant globex.
// Backend clients: "backend" may sign users in, "worker" and "web" may not.
func newFixture(t *testing.T) fixture { return newFixtureWith(t, "on") }

// newFixtureWith is newFixture with the passkeys "on", "off" (the endpoint has
// none) or "dead" (their store lost its database).
func newFixtureWith(t *testing.T, passkeys string) fixture {
	t.Helper()
	ctx := context.Background()
	logs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	pool, err := db.Open(ctx, dbtest.New(t), logger)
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
	f := fixture{pool: pool, secrets: map[string]string{}, logs: logs}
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
	client(directory.Client{ID: "backend", Audience: "billing-api", Grants: []string{directory.GrantDirectSignIn, directory.GrantRefreshToken}})
	client(directory.Client{ID: "ops", Grants: []string{directory.GrantDirectSignIn, directory.GrantRefreshToken}, ManagementAPI: true})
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
	must(directory.CreateRole(ctx, pool, "acme", directory.Role{ID: "operator", Permissions: []string{"tugra:users:read"}}))
	must(directory.AssignRole(ctx, pool, "acme", f.ada.ID, "operator"))

	box, err := encrypt.New(make([]byte, 32))
	must(err)
	store := keys.NewStore(pool, box)
	issuer := token.NewIssuer(store)
	sessions := session.NewService(pool, box, issuer)
	limiter := ratelimit.New(pool, box.Derive("ratelimit"))
	recorder := audit.NewRecorder(pool, logger)
	f.factors = totp.NewStore(pool, box, limiter, logger).WithClock(totptest.Now).WithRecoveryAudit(recorder)
	f.inbox = noticetest.Attach(t, pool, recorder)
	// Every kind of sign-in of the direct API is seen by the same detector.
	sessions.WatchSignIns(suspicious.New(suspicious.Options{Pool: pool, Audit: recorder, Notice: f.inbox.Notifier(), Logger: logger}))
	f.kit = enrolcodetest.OnInbox(pool, box, limiter, f.inbox)
	f.fake = idptest.New(t)
	f.idps = idpstore.NewStore(pool, box)
	f.observed = &observed{}
	direct := signin.NewEndpoint(pool, sessions, limiter, f.factors, recorder, logger).WithEnrolment(f.kit.Service).
		WithSocial(signin.SocialOptions{Providers: f.fake.Registry(), Store: f.idps, Observe: f.observed.add})
	switch passkeys {
	case "on":
		f.passkeys, err = passkey.NewStore(pool, publicURL)
		must(err)
		direct.WithPasskeys(f.passkeys)
	case "dead":
		closed, err := db.Open(ctx, dbtest.New(t), logger)
		must(err)
		closed.Close()
		dead, err := passkey.NewStore(closed, publicURL)
		must(err)
		direct.WithPasskeys(dead)
	}
	direct.ClientIP = clientip.New(nil)
	f.sessionService = sessions
	srv := httptest.NewServer(server.Handler(server.Options{
		Ready: pool.Ping, PublicURL: publicURL, PublicKeys: store.Public,
		Token: oauth.NewTokenEndpoint(oauth.TokenOptions{
			Pool: pool, Issuer: issuer, Sessions: sessions, Codes: oauth.NewCodes(pool), Limiter: limiter, ClientIP: clientip.New(nil),
			Audit: audit.NewRecorder(pool, logger), Logger: logger,
		}).Serve,
		SignIn: direct.Serve, SignOut: direct.SignOut, ChangePassword: direct.ChangePassword,
		SignInMFA: direct.MFA, SignInMFAEnroll: direct.MFAEnroll, SignInMFAConfirm: direct.MFAConfirm,
		MFAEnroll: direct.SelfEnroll, MFAConfirm: direct.SelfConfirm, MFARemove: direct.SelfRemove, MFARecoveryCodes: direct.SelfRecoveryCodes,
		SignInMFAEnrolCode: direct.MFAEnrolCode, MFAEnrolCode: direct.SelfEnrolCode,
		SignInSocial: direct.SocialSignIn, SignInSocialNonce: direct.SocialNonce,
		SignInPasskeyOptions: direct.PasskeyOptions, SignInPasskey: direct.PasskeySignIn, SignInMFAPasskey: direct.MFAPasskeyOptions,
	}, logger))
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
	if res.header.Get("Cache-Control") != "no-store" || res.body["refresh_token"] == "" || res.body["refresh_token"] == nil {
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
	if !slices.Equal(list("roles"), []any{"accountant", "operator"}) || !slices.Equal(list("permissions"), []any{"invoice:read"}) ||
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
	backend, err := directory.GetClient(ctx, f.pool, "acme", "backend")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.sessionService.Start(ctx, "acme", publicURL+"/t/acme", f.ada, backend, backend.TokenAudience()); err == nil {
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

// refresh calls the token endpoint with the refresh_token grant.
func (f fixture) refresh(t *testing.T, client, refresh string, extra ...string) response {
	t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
	for i := 0; i < len(extra); i += 2 {
		form.Set(extra[i], extra[i+1])
	}
	secret := f.secrets[client]
	return f.send(t, request{path: "/t/acme/oauth/token", client: client, secret: secret, body: form.Encode(),
		contentType: "application/x-www-form-urlencoded"})
}

func (f fixture) signedIn(t *testing.T) (access, refresh string) {
	t.Helper()
	res := f.backend(t, login("ada", "correct horse battery"))
	access, _ = res.body["access_token"].(string)
	refresh, _ = res.body["refresh_token"].(string)
	if res.status != http.StatusOK || refresh == "" {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	return access, refresh
}

func sessionID(t *testing.T, access string) string {
	t.Helper()
	parsed, err := jwt.ParseSigned(access, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := parsed.UnsafeClaimsWithoutVerification(&claims); err != nil {
		t.Fatal(err)
	}
	sid, _ := claims["sid"].(string)
	return sid
}

func TestRefreshOverHTTP(t *testing.T) {
	f := newFixture(t)
	access, refresh := f.signedIn(t)

	res := f.refresh(t, "backend", refresh)
	next, _ := res.body["refresh_token"].(string)
	if res.status != http.StatusOK || next == "" || next == refresh || res.body["token_type"] != "Bearer" ||
		res.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s %v", res.status, res.raw, res.header)
	}
	if sessionID(t, res.body["access_token"].(string)) != sessionID(t, access) {
		t.Error("the session changed")
	}
	set := f.jwks(t, "/t/acme")
	parsed, err := jwt.ParseSigned(res.body["access_token"].(string), []jose.SignatureAlgorithm{jose.RS256})
	var claims jwt.Claims
	if err != nil || parsed.Claims(set, &claims) != nil || claims.Issuer != publicURL+"/t/acme" || claims.Audience[0] != "billing-api" {
		t.Errorf("%v %+v", err, claims)
	}

	again := f.refresh(t, "backend", refresh) // inside the grace period
	if again.body["refresh_token"] != next {
		t.Errorf("a repeat got %v, want the same successor", again.body["refresh_token"])
	}

	f.exec(t, "UPDATE refresh_tokens SET used_at = now() - interval '11 seconds' WHERE used_at IS NOT NULL")
	reuse := f.refresh(t, "backend", refresh)
	if reuse.status != 400 || reuse.body["error"] != "invalid_grant" || f.sessions(t, true) != 0 {
		t.Errorf("reuse: %d %s, open sessions %d", reuse.status, reuse.raw, f.sessions(t, true))
	}
}

func (f fixture) exec(t *testing.T, query string) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), query); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshRefusals(t *testing.T) {
	f := newFixture(t)
	_, refresh := f.signedIn(t)
	for name, c := range map[string]struct {
		res    response
		status int
		error  string
	}{
		"unknown token":     {f.refresh(t, "backend", "nope"), 400, "invalid_grant"},
		"no token":          {f.refresh(t, "backend", ""), 400, "invalid_request"},
		"any scope":         {f.refresh(t, "backend", refresh, "scope", "openid"), 400, "invalid_scope"},
		"client without it": {f.refresh(t, "worker", refresh), 400, "unauthorized_client"},
		"wrong client":      {f.send(t, request{path: "/t/acme/oauth/token", client: "backend", secret: "nope", contentType: "application/x-www-form-urlencoded", body: "grant_type=refresh_token&refresh_token=" + refresh}), 401, "invalid_client"},
	} {
		if c.res.status != c.status || c.res.body["error"] != c.error || c.res.body["access_token"] != nil {
			t.Errorf("%s: %d %s", name, c.res.status, c.res.raw)
		}
	}
	// A refresh token belongs to the client it was issued to.
	other := f.send(t, request{path: "/t/acme/oauth/token", client: "worker", secret: f.secrets["worker"], contentType: "application/x-www-form-urlencoded",
		body: "grant_type=refresh_token&refresh_token=" + refresh})
	if other.body["access_token"] != nil {
		t.Errorf("another client refreshed: %s", other.raw)
	}
	if f.sessions(t, true) != 1 {
		t.Error("a refused refresh ended the session")
	}
}

func (f fixture) signOut(t *testing.T, r request) response {
	t.Helper()
	r.path = "/t/acme/sign-out"
	return f.send(t, r)
}

func TestSignOut(t *testing.T) {
	f := newFixture(t)
	access, refresh := f.signedIn(t)
	_, otherRefresh := f.signedIn(t)
	body := `{"session_id": "` + sessionID(t, access) + `"}`

	if res := f.signOut(t, request{client: "worker", secret: f.secrets["worker"], body: body}); res.status != 403 {
		t.Errorf("a client without direct_sign_in: %d", res.status)
	}
	if res := f.signOut(t, request{body: body}); res.status != 401 {
		t.Errorf("no client: %d", res.status)
	}
	if res := f.signOut(t, request{client: "backend", secret: f.secrets["backend"], body: `{"session_id": "x"}`}); res.status != 400 || res.body["error"] != "invalid_request" {
		t.Errorf("malformed id: %d %s", res.status, res.raw)
	}
	res := f.signOut(t, request{client: "backend", secret: f.secrets["backend"], body: body})
	if res.status != http.StatusNoContent || res.raw != "" {
		t.Fatalf("%d %q", res.status, res.raw)
	}
	if f.sessions(t, true) != 1 {
		t.Errorf("%d open sessions, want only the other one", f.sessions(t, true))
	}
	if res := f.refresh(t, "backend", refresh); res.body["error"] != "invalid_grant" {
		t.Errorf("refresh after sign-out: %s", res.raw)
	}
	if res := f.refresh(t, "backend", otherRefresh); res.status != 200 {
		t.Errorf("the other session: %s", res.raw)
	}
	unknown := `{"session_id": "00000000-0000-0000-0000-000000000000"}`
	if res := f.signOut(t, request{client: "backend", secret: f.secrets["backend"], body: unknown}); res.status != http.StatusNoContent {
		t.Errorf("unknown session: %d", res.status)
	}
}

func TestChangePassword(t *testing.T) {
	f := newFixture(t)
	_, refresh := f.signedIn(t)
	change := func(current, next string) response {
		b, _ := json.Marshal(map[string]string{"login": "ada", "password": current, "new_password": next})
		return f.send(t, request{path: "/t/acme/change-password", client: "backend", secret: f.secrets["backend"], body: string(b)})
	}

	if res := change("wrong", "a brand new password"); res.status != 401 || res.body["error"] != "invalid_credentials" {
		t.Errorf("wrong password: %d %s", res.status, res.raw)
	}
	if res := change("correct horse battery", "short"); res.status != 400 || res.body["error"] != "invalid_request" {
		t.Errorf("weak password: %d %s", res.status, res.raw)
	}
	if res := change("correct horse battery", ""); res.status != 400 {
		t.Errorf("no new password: %d", res.status)
	}
	if f.sessions(t, true) != 1 {
		t.Fatal("a refused change ended the session")
	}

	if n := len(f.inbox.Messages(t)); n != 0 {
		t.Fatalf("%d notices for refused changes", n)
	}
	if res := change("correct horse battery", "a brand new password"); res.status != http.StatusNoContent || res.raw != "" {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if got := f.inbox.Messages(t); len(got) != 1 || got[0].To != "ada@acme.com" || !strings.Contains(got[0].Data, "Your password was changed") {
		t.Errorf("notices after the change: %+v", got)
	}
	if f.sessions(t, true) != 0 {
		t.Error("the sessions are still open")
	}
	if res := f.refresh(t, "backend", refresh); res.body["error"] != "invalid_grant" {
		t.Errorf("refresh after the change: %s", res.raw)
	}
	if res := f.backend(t, login("ada", "correct horse battery")); res.status != 401 {
		t.Errorf("the old password works: %d", res.status)
	}
	if res := f.backend(t, login("ada", "a brand new password")); res.status != 200 {
		t.Errorf("the new password: %d", res.status)
	}
}

func loginFrom(ip, login, password string) string {
	b, _ := json.Marshal(map[string]string{"login": login, "password": password, "ip": ip})
	return string(b)
}

func TestSignInIsLimitedPerAccount(t *testing.T) {
	f := newFixture(t)
	attempts := func(login string) (statuses []int, bodies []string) {
		for range 7 {
			res := f.backend(t, loginFrom("", login, "wrong password"))
			statuses, bodies = append(statuses, res.status), append(bodies, res.raw)
		}
		return statuses, bodies
	}
	known, knownBodies := attempts("ada")
	unknown, unknownBodies := attempts("nobody")
	want := []int{401, 401, 401, 401, 401, 429, 429}
	if !slices.Equal(known, want) || !slices.Equal(unknown, want) {
		t.Fatalf("known %v, unknown %v, want %v", known, unknown, want)
	}
	// An account that exists looks like one that does not.
	if !slices.Equal(knownBodies, unknownBodies) || !strings.Contains(knownBodies[5], `"too_many_attempts"`) {
		t.Errorf("%q differs from %q", knownBodies, unknownBodies)
	}

	// A locked account refuses even the right password, and opens no session.
	res := f.backend(t, login("ada", "correct horse battery"))
	retry, err := strconv.Atoi(res.header.Get("Retry-After"))
	if res.status != 429 || err != nil || retry < 14*60 || retry > 15*60 || res.body["access_token"] != nil {
		t.Errorf("%d %s Retry-After %q", res.status, res.raw, res.header.Get("Retry-After"))
	}
	if f.sessions(t, false) != 0 {
		t.Error("a locked account got a session")
	}
	if res := f.backend(t, login("grace@acme.com", "another long password")); res.status != 200 {
		t.Errorf("another account: %d", res.status)
	}
}

func TestSuccessfulSignInStartsTheCountOver(t *testing.T) {
	f := newFixture(t)
	for range 4 {
		f.backend(t, login("ada", "wrong"))
	}
	if res := f.backend(t, login("ada", "correct horse battery")); res.status != 200 {
		t.Fatalf("%d", res.status)
	}
	for i := 1; i <= 5; i++ {
		if res := f.backend(t, login("ada", "wrong")); res.status != 401 {
			t.Fatalf("attempt %d after the success: %d", i, res.status)
		}
	}
}

func TestSignInIsLimitedPerIPAddress(t *testing.T) {
	f := newFixture(t)
	for i := range 20 {
		if res := f.backend(t, loginFrom("203.0.113.7", "user"+strconv.Itoa(i), "wrong")); res.status != 401 {
			t.Fatalf("attempt %d: %d", i+1, res.status)
		}
	}
	if res := f.backend(t, loginFrom("203.0.113.7", "grace@acme.com", "another long password")); res.status != 429 {
		t.Errorf("the 21st attempt from one address: %d", res.status)
	}
	if res := f.backend(t, loginFrom("203.0.113.8", "grace@acme.com", "another long password")); res.status != 200 {
		t.Errorf("another address: %d", res.status)
	}
	// Without an address only the account counts.
	for i := range 30 {
		if res := f.backend(t, loginFrom("", "other"+strconv.Itoa(i), "wrong")); res.status != 401 {
			t.Fatalf("attempt %d without an address: %d", i+1, res.status)
		}
	}
	for _, ip := range []string{"not an ip", "203.0.113.7/24", "1.2.3"} {
		if res := f.backend(t, loginFrom(ip, "ada", "wrong")); res.status != 400 || res.body["error"] != "invalid_request" {
			t.Errorf("ip %q: %d %s", ip, res.status, res.raw)
		}
	}
}

func TestChangePasswordIsLimited(t *testing.T) {
	f := newFixture(t)
	change := func(current string) response {
		b, _ := json.Marshal(map[string]string{"login": "ada", "password": current, "new_password": "a brand new password", "ip": "203.0.113.9"})
		return f.send(t, request{path: "/t/acme/change-password", client: "backend", secret: f.secrets["backend"], body: string(b)})
	}
	for i := 1; i <= 5; i++ {
		if res := change("wrong"); res.status != 401 {
			t.Fatalf("attempt %d: %d", i, res.status)
		}
	}
	if res := change("correct horse battery"); res.status != 429 {
		t.Errorf("the right password of a locked account: %d", res.status)
	}
	// Both endpoints count against the same account.
	if res := f.backend(t, loginFrom("", "ada", "correct horse battery")); res.status != 429 {
		t.Errorf("sign-in after the failed changes: %d", res.status)
	}
}

func TestSignInForTheManagementAudience(t *testing.T) {
	f := newFixture(t)
	body := func(audience string) string {
		b, _ := json.Marshal(map[string]string{"login": "ada", "password": "correct horse battery", "audience": audience})
		return string(b)
	}
	send := func(client, audience string) response {
		return f.send(t, request{path: "/t/acme/sign-in", client: client, secret: f.secrets[client], body: body(audience)})
	}
	claims := func(res response) map[string]any {
		t.Helper()
		access, _ := res.body["access_token"].(string)
		parsed, err := jwt.ParseSigned(access, []jose.SignatureAlgorithm{jose.RS256})
		if err != nil {
			t.Fatalf("%d %s", res.status, res.raw)
		}
		var c map[string]any
		if err := parsed.UnsafeClaimsWithoutVerification(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}

	managed := send("ops", "tugra")
	c := claimsOf(t, managed, claims)
	if c["aud"] != "tugra" || !slices.Equal(c["permissions"].([]any), []any{"tugra:users:read"}) || c["sid"] == nil {
		t.Errorf("management token: %v", c)
	}
	if managed.body["refresh_token"] != nil {
		t.Error("a management token comes with a refresh token")
	}
	if app := claims(send("ops", "")); app["aud"] != "ops" || !slices.Equal(app["permissions"].([]any), []any{"invoice:read"}) {
		t.Errorf("application token: %v", app)
	}
	if send("ops", "").body["refresh_token"] == nil {
		t.Error("an application token comes without a refresh token")
	}

	// A client without management_api is refused before the password is checked,
	// and the refusal does not count as a failed password.
	for _, audience := range []string{"tugra", "other"} {
		res := send("backend", audience)
		if res.status != 400 || res.body["error"] != "invalid_request" || res.body["access_token"] != nil {
			t.Errorf("audience %q: %d %s", audience, res.status, res.raw)
		}
	}
	for range 10 {
		send("backend", "tugra")
	}
	if res := send("backend", "billing-api"); res.status != 200 {
		t.Errorf("own audience after refusals: %d", res.status)
	}
}

func claimsOf(t *testing.T, res response, claims func(response) map[string]any) map[string]any {
	t.Helper()
	return claims(res)
}

// The email address and the username of a user share one limit, and the answers
// do not tell whether two logins belong to one user.
func TestLoginsOfOneUserShareALimit(t *testing.T) {
	f := newFixture(t)
	try := func(name, password string) int {
		return f.backend(t, login(name, password)).status
	}
	for range 5 {
		if got := try("ada", "wrong password!"); got != http.StatusUnauthorized {
			t.Fatalf("status = %d", got)
		}
	}
	sequence := func(name string) (statuses []int) {
		for range 6 {
			statuses = append(statuses, try(name, "correct horse battery"))
		}
		return statuses
	}
	known := sequence("ada@acme.com")
	for range 5 {
		try("nobody", "wrong password!")
	}
	unknown := sequence("nobody@acme.com")
	want := []int{401, 401, 401, 401, 401, 429}
	if !slices.Equal(known, want) || !slices.Equal(unknown, want) {
		t.Errorf("the second login of a locked user answers %v, of no user %v, want %v", known, unknown, want)
	}
}

// A sign-in that worked is not undone by counters that cannot be cleared; the
// failure is logged with the tenant.
func TestSignInLogsCountersThatCannotBeCleared(t *testing.T) {
	f := newFixture(t)
	if _, err := f.pool.Exec(context.Background(), `
		CREATE FUNCTION refuse_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
		CREATE TRIGGER refuse_delete BEFORE DELETE ON rate_limits FOR EACH ROW EXECUTE FUNCTION refuse_delete()`); err != nil {
		t.Fatal(err)
	}
	if res := f.backend(t, login("ada", "correct horse battery")); res.status != 200 {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if logs := f.logs.String(); !strings.Contains(logs, "cannot reset the attempts") || !strings.Contains(logs, `"tenant":"acme"`) {
		t.Errorf("logs: %s", logs)
	}
}

// Wrong client secrets are limited like they are at the token endpoint, for all
// the paths that authenticate a client; right ones are not counted.
func TestWrongClientSecretsAreRateLimited(t *testing.T) {
	f := newFixture(t)
	good := login("ada@acme.com", "correct horse battery")
	// Many right requests do not use the limit up.
	for range 40 {
		if res := f.backend(t, good); res.status != http.StatusOK {
			t.Fatalf("right secret: %d %s", res.status, res.raw)
		}
	}
	paths := []string{"/t/acme/sign-in", "/t/acme/change-password", "/t/acme/sign-out"}
	var last response
	for i := range ratelimit.TokenClient.Source.Max {
		last = f.send(t, request{path: paths[i%len(paths)], client: "backend", secret: "wrong secret", body: good})
		if last.status != http.StatusUnauthorized || last.body["error"] != "invalid_client" {
			t.Fatalf("wrong secret %d: %d %s", i, last.status, last.raw)
		}
	}
	last = f.send(t, request{client: "backend", secret: "wrong secret", body: good})
	if last.status != http.StatusTooManyRequests || last.body["error"] != "too_many_attempts" || last.header.Get("Retry-After") == "" {
		t.Fatalf("over the limit: %d %s", last.status, last.raw)
	}
	// The address is locked, also for the right secret, as at the token endpoint.
	if res := f.backend(t, good); res.status != http.StatusTooManyRequests {
		t.Errorf("right secret while locked: %d", res.status)
	}
	// Another tenant is not affected.
	if res := f.send(t, request{path: "/t/globex/sign-in", client: "backend", secret: "wrong secret", body: good}); res.status != http.StatusUnauthorized {
		t.Errorf("another tenant: %d", res.status)
	}
}
