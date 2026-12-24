package oauth_test

import (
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

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/oauth"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/token"
)

const publicURL = "https://id.example.com"

var discard = slog.New(slog.DiscardHandler)

type fixture struct {
	url     string
	pool    *pgxpool.Pool
	secrets map[string]string // by tenant and client id
}

// newFixture serves two tenants and the system realm. Each has a client
// "worker"; acme's has a role and its own audience.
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
	add := func(tenant string, client directory.Client) {
		t.Helper()
		must(directory.CreateClient(ctx, pool, tenant, client))
		if client.Public {
			return
		}
		secret := directory.NewSecret()
		_, err := directory.AddClientSecret(ctx, pool, tenant, client.ID, secret)
		must(err)
		f.secrets[tenant+"/"+client.ID] = secret
	}
	grants := []string{directory.GrantClientCredentials}
	must(directory.CreateTenant(ctx, pool, "acme", "Acme"))
	must(directory.CreateTenant(ctx, pool, "globex", "Globex"))
	add("acme", directory.Client{ID: "worker", Audience: "billing-api", Grants: grants})
	add("acme", directory.Client{ID: "ops", Grants: grants, ManagementAPI: true})
	add("acme", directory.Client{ID: "web", Grants: []string{directory.GrantAuthorizationCode}})
	add("acme", directory.Client{ID: "spa", Public: true, Grants: []string{directory.GrantAuthorizationCode}})
	add("acme", directory.Client{ID: "off", Grants: grants, Disabled: true})
	add("globex", directory.Client{ID: "worker", Grants: grants})
	add(directory.SystemTenant, directory.Client{ID: "worker", Grants: grants})
	must(directory.CreatePermission(ctx, pool, "acme", "invoice:read"))
	must(directory.CreateRole(ctx, pool, "acme", directory.Role{ID: "accountant", Permissions: []string{"invoice:read"}}))
	must(directory.AssignClientRole(ctx, pool, "acme", "worker", "accountant"))
	must(directory.CreateRole(ctx, pool, "acme", directory.Role{ID: "operator", Permissions: []string{"tugra:users:read", "invoice:read"}}))
	must(directory.AssignClientRole(ctx, pool, "acme", "ops", "operator"))

	box, err := encrypt.New(make([]byte, 32))
	must(err)
	store := keys.NewStore(pool, box)
	issuer := token.NewIssuer(store)
	tokens := oauth.NewTokenEndpoint(oauth.TokenOptions{
		Pool: pool, Issuer: issuer, Sessions: session.NewService(pool, box, issuer), Codes: oauth.NewCodes(pool),
		Limiter: ratelimit.New(pool, box.Derive("ratelimit")), ClientIP: clientip.New(nil), Audit: audit.NewRecorder(pool, discard), Logger: discard,
	})
	srv := httptest.NewServer(server.Handler(server.Options{Ready: pool.Ping, PublicURL: publicURL, PublicKeys: store.Public, Token: tokens.Serve}, discard))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

type response struct {
	status int
	header http.Header
	body   map[string]any
}

// post sends form to path. A client id is sent with HTTP Basic authentication.
func (f fixture) post(t *testing.T, path, clientID, secret string, form url.Values) response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.url+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if clientID != "" {
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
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
	out := response{status: res.StatusCode, header: res.Header}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func machine(extra ...string) url.Values {
	v := url.Values{"grant_type": {"client_credentials"}}
	for i := 0; i < len(extra); i += 2 {
		v.Set(extra[i], extra[i+1])
	}
	return v
}

func (f fixture) token(t *testing.T, realm, tenant string) string {
	t.Helper()
	res := f.post(t, realm+"/oauth/token", "worker", f.secrets[tenant+"/worker"], machine())
	token, _ := res.body["access_token"].(string)
	if res.status != http.StatusOK || token == "" {
		t.Fatalf("%s: %d %v", realm, res.status, res.body)
	}
	return token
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

// verify checks token the way a resource server does, with nothing but the keys.
func verify(token string, set jose.JSONWebKeySet, want jwt.Expected) (map[string]any, error) {
	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return nil, err
	}
	var registered jwt.Claims
	var all map[string]any
	if err := parsed.Claims(set, &registered, &all); err != nil {
		return nil, err
	}
	want.Time = time.Now()
	return all, registered.Validate(want)
}

func TestMachineToken(t *testing.T) {
	f := newFixture(t)
	res := f.post(t, "/t/acme/oauth/token", "worker", f.secrets["acme/worker"], machine())
	if res.status != http.StatusOK || res.body["token_type"] != "Bearer" || res.body["expires_in"] != float64(600) {
		t.Fatalf("%d %v", res.status, res.body)
	}
	if res.header.Get("Cache-Control") != "no-store" || res.body["refresh_token"] != nil || res.body["id_token"] != nil {
		t.Errorf("headers %v body %v", res.header, res.body)
	}
	token := res.body["access_token"].(string)
	header, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
	if err != nil || !strings.Contains(string(header), `"typ":"at+jwt"`) {
		t.Errorf("header %s", header)
	}
	claims, err := verify(token, f.jwks(t, "/t/acme"), jwt.Expected{
		Issuer: publicURL + "/t/acme", Subject: "worker", AnyAudience: jwt.Audience{"billing-api"},
	})
	if err != nil {
		t.Fatal(err)
	}
	list := func(name string) []any { l, _ := claims[name].([]any); return l }
	if claims["client_id"] != "worker" || claims["aud"] != "billing-api" ||
		!slices.Equal(list("roles"), []any{"accountant"}) || !slices.Equal(list("permissions"), []any{"invoice:read"}) {
		t.Errorf("claims %v", claims)
	}
	if claims["jti"] == "" || claims["sid"] != nil || claims["email"] != nil ||
		claims["exp"].(float64)-claims["iat"].(float64) != 600 {
		t.Errorf("claims %v", claims)
	}
	again := f.token(t, "/t/acme", "acme")
	other, err := verify(again, f.jwks(t, "/t/acme"), jwt.Expected{})
	if err != nil || other["jti"] == claims["jti"] {
		t.Errorf("jti repeats: %v %v", err, other)
	}
}

func TestRolesOnlyMachineTokens(t *testing.T) {
	f := newFixture(t)
	s := directory.DefaultSettings
	s.TokenClaims = directory.TokenClaimsRolesOnly
	if err := directory.UpdateSettings(context.Background(), f.pool, "acme", s); err != nil {
		t.Fatal(err)
	}
	claimsOf := func(client string, extra ...string) map[string]any {
		t.Helper()
		res := f.post(t, "/t/acme/oauth/token", client, f.secrets["acme/"+client], machine(extra...))
		token, _ := res.body["access_token"].(string)
		c, err := verify(token, f.jwks(t, "/t/acme"), jwt.Expected{})
		if err != nil {
			t.Fatalf("%d %v: %v", res.status, res.body, err)
		}
		return c
	}
	// An application token has the roles and no permissions claim.
	worker := claimsOf("worker")
	if _, ok := worker["permissions"]; ok || !slices.Equal(worker["roles"].([]any), []any{"accountant"}) {
		t.Errorf("application token: %v", worker)
	}
	if own := claimsOf("ops"); own["permissions"] != nil || !slices.Equal(own["roles"].([]any), []any{"operator"}) {
		t.Errorf("application token of ops: %v", own)
	}
	// A token for the management audience keeps its tugra: permissions.
	if managed := claimsOf("ops", "audience", "tugra"); !slices.Equal(managed["permissions"].([]any), []any{"tugra:users:read"}) {
		t.Errorf("management token: %v", managed)
	}
	// Another tenant is not touched.
	res := f.post(t, "/t/globex/oauth/token", "worker", f.secrets["globex/worker"], machine())
	other, err := verify(res.body["access_token"].(string), f.jwks(t, "/t/globex"), jwt.Expected{})
	if err != nil || other["permissions"] == nil {
		t.Errorf("globex: %v %v", other, err)
	}
}

func TestSecretInTheFormAndDefaultAudience(t *testing.T) {
	f := newFixture(t)
	for realm, tenant := range map[string]string{"/t/globex": "globex", "/system": directory.SystemTenant} {
		res := f.post(t, realm+"/oauth/token", "", "", machine("client_id", "worker", "client_secret", f.secrets[tenant+"/worker"]))
		token, _ := res.body["access_token"].(string)
		claims, err := verify(token, f.jwks(t, realm), jwt.Expected{Issuer: publicURL + realm, AnyAudience: jwt.Audience{"worker"}})
		if err != nil {
			t.Fatalf("%s: %d %v %v", realm, res.status, res.body, err)
		}
		if roles, ok := claims["roles"].([]any); !ok || len(roles) != 0 {
			t.Errorf("%s: roles %v, want an empty list", realm, claims["roles"])
		}
	}
}

func TestTenantsDoNotAcceptEachOther(t *testing.T) {
	f := newFixture(t)
	if _, err := verify(f.token(t, "/t/acme", "acme"), f.jwks(t, "/t/globex"), jwt.Expected{}); err == nil {
		t.Error("globex accepts a token of acme")
	}
	for _, realm := range []string{"/t/globex", "/system", "/t/nobody"} {
		res := f.post(t, realm+"/oauth/token", "worker", f.secrets["acme/worker"], machine())
		if res.status != http.StatusUnauthorized || res.body["error"] != "invalid_client" {
			t.Errorf("acme's secret at %s: %d %v", realm, res.status, res.body)
		}
	}
}

func TestTokenRefusals(t *testing.T) {
	f := newFixture(t)
	secret := f.secrets["acme/worker"]
	for name, c := range map[string]struct {
		id, secret string
		form       url.Values
		status     int
		error      string
	}{
		"wrong secret":   {"worker", "nope", machine(), 401, "invalid_client"},
		"unknown client": {"ghost", secret, machine(), 401, "invalid_client"},
		"disabled":       {"off", f.secrets["acme/off"], machine(), 401, "invalid_client"},
		"public client":  {"spa", "", machine(), 401, "invalid_client"},
		"zero byte":      {"wor\x00ker", secret, machine(), 401, "invalid_client"},
		"grant not held": {"web", f.secrets["acme/web"], machine(), 400, "unauthorized_client"},
		"any scope":      {"worker", secret, machine("scope", "openid"), 400, "invalid_scope"},
		"two methods":    {"worker", secret, machine("client_id", "worker", "client_secret", secret), 400, "invalid_request"},
		"no grant type":  {"worker", secret, url.Values{}, 400, "invalid_request"},
		"password grant": {"worker", secret, url.Values{"grant_type": {"password"}}, 400, "unsupported_grant_type"},
		"code grant":     {"web", f.secrets["acme/web"], url.Values{"grant_type": {"authorization_code"}, "code": {"x"}}, 400, "invalid_request"},
		"jwt bearer":     {"", "", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {"x"}}, 400, "unsupported_grant_type"},
		"too large":      {"worker", secret, machine("x", strings.Repeat("a", 70_000)), 400, "invalid_request"},
	} {
		res := f.post(t, "/t/acme/oauth/token", c.id, c.secret, c.form)
		if res.status != c.status || res.body["error"] != c.error || res.body["access_token"] != nil {
			t.Errorf("%s: %d %v", name, res.status, res.body)
		}
		if res.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control %q", name, res.header.Get("Cache-Control"))
		}
		if basic := c.status == 401 && c.id != ""; basic != (res.header.Get("WWW-Authenticate") != "") {
			t.Errorf("%s: WWW-Authenticate %q", name, res.header.Get("WWW-Authenticate"))
		}
	}

	// RFC 6749 keeps client credentials out of URLs, which end up in logs.
	res := f.post(t, "/t/acme/oauth/token?client_id=worker&client_secret="+secret, "", "", machine())
	if res.status != 400 || res.body["error"] != "invalid_request" {
		t.Errorf("secret in the URL: %d %v", res.status, res.body)
	}
	get, err := http.Get(f.url + "/t/acme/oauth/token")
	if err != nil {
		t.Fatal(err)
	}
	_ = get.Body.Close()
	if get.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", get.StatusCode)
	}
}

func TestTokenFailureShowsNoDetails(t *testing.T) {
	f := newFixture(t)
	f.pool.Close()
	res := f.post(t, "/t/acme/oauth/token", "worker", f.secrets["acme/worker"], machine())
	if res.status != 500 || res.body["error"] != "server_error" || res.body["error_description"] != nil {
		t.Errorf("%d %v", res.status, res.body)
	}
}

func TestAudienceOfAMachineToken(t *testing.T) {
	f := newFixture(t)
	claimsOf := func(res response) map[string]any {
		t.Helper()
		token, _ := res.body["access_token"].(string)
		claims, err := verify(token, f.jwks(t, "/t/acme"), jwt.Expected{})
		if err != nil {
			t.Fatalf("%d %v: %v", res.status, res.body, err)
		}
		return claims
	}
	list := func(c map[string]any) []any { l, _ := c["permissions"].([]any); return l }

	// A client with management_api may ask for the management audience, and only
	// then does the token carry tugra: permissions.
	ops := func(extra ...string) response {
		return f.post(t, "/t/acme/oauth/token", "ops", f.secrets["acme/ops"], machine(extra...))
	}
	managed := claimsOf(ops("audience", "tugra"))
	if managed["aud"] != "tugra" || !slices.Equal(list(managed), []any{"tugra:users:read"}) {
		t.Errorf("management token: %v", managed)
	}
	own := claimsOf(ops())
	if own["aud"] != "ops" || !slices.Equal(list(own), []any{"invoice:read"}) {
		t.Errorf("application token: %v", own)
	}
	if got := claimsOf(ops("audience", "ops")); got["aud"] != "ops" {
		t.Errorf("own audience asked for by name: %v", got)
	}

	// Without management_api the audience is refused, for every spelling.
	for _, audience := range []string{"tugra", "Tugra", "tugra ", "billing-api-2", "ops"} {
		res := f.post(t, "/t/acme/oauth/token", "worker", f.secrets["acme/worker"], machine("audience", audience))
		if res.status != http.StatusBadRequest || res.body["error"] != "invalid_target" || res.body["access_token"] != nil {
			t.Errorf("audience %q: %d %v", audience, res.status, res.body)
		}
	}
	if res := ops("audience", "something-else"); res.status != http.StatusBadRequest || res.body["error"] != "invalid_target" {
		t.Errorf("an audience that is not the client's: %d %v", res.status, res.body)
	}
}

func TestManagementTokensAreAudited(t *testing.T) {
	f := newFixture(t)
	f.post(t, "/t/acme/oauth/token", "ops", f.secrets["acme/ops"], machine())
	f.post(t, "/t/acme/oauth/token", "ops", f.secrets["acme/ops"], machine("audience", "tugra"))
	f.post(t, "/t/acme/oauth/token", "worker", f.secrets["acme/worker"], machine("audience", "tugra")) // refused
	events, err := audit.List(context.Background(), f.pool, "acme", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	// Only the token for the management API is recorded, and who got it.
	if len(events) != 1 || events[0].Action != "token.issue" || events[0].Actor.ID != "ops" || events[0].Actor.Type != audit.Client ||
		events[0].Details["audience"] != "tugra" || events[0].Outcome != audit.Success {
		t.Errorf("%+v", events)
	}
}
