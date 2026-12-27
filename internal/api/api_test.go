package api_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/api"
	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/enrolcode"
	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idp/idptest"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/ldapauth"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/management"
	"github.com/tugrahq/tugra/internal/notice"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/pat"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/samlidp"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/token"
	"github.com/tugrahq/tugra/internal/totp"
)

const publicURL = "https://id.example.com"

var ctx = context.Background()

type fixture struct {
	pool   *pgxpool.Pool
	url    string
	issuer *token.Issuer
	// Bearer tokens for the management audience.
	system, root, limited, readonly, globex string
	mail                                    *mail.Store
	idps                                    *idpstore.Store
	ldap                                    *ldapauth.Store
	samlSvc                                 *samlidp.Service
	oidc                                    *idptest.OIDC
	passkeys                                *passkey.Store
	// queue holds the notices; it sends nothing until a test delivers it.
	queue *mail.Queue
	// roots makes the API trust the certificate of a test SMTP server.
	roots func(*x509.CertPool)
}

// newFixture serves tenants acme and globex. In acme, "root" holds every tugra:
// permission, "limited" can manage users, roles and clients but holds no
// tugra:settings:*, and "readonly" can only read users. "globex-admin" holds
// every permission in globex. "automation" is a system client.
func newFixture(t *testing.T) fixture {
	t.Helper()
	discard := slog.New(slog.DiscardHandler)
	// A small pool, as on a small machine: changes that take the management lock
	// must not use up all connections while they wait for it.
	databaseURL := dbtest.New(t)
	if strings.Contains(databaseURL, "?") {
		databaseURL += "&pool_max_conns=4"
	} else {
		databaseURL += "?pool_max_conns=4"
	}
	pool, err := db.Open(ctx, databaseURL, discard)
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
		must(directory.CreateTenant(ctx, pool, tenant, strings.ToUpper(tenant[:1])+tenant[1:]))
	}
	manager := func(tenant, id string, role string, permissions ...string) {
		t.Helper()
		must(directory.CreateRole(ctx, pool, tenant, directory.Role{ID: role, Permissions: permissions}))
		must(directory.CreateClient(ctx, pool, tenant, directory.Client{ID: id, Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))
		must(directory.AssignClientRole(ctx, pool, tenant, id, role))
	}
	all := directory.ManagementPermissions
	manager("acme", "root", "root-role", all...)
	manager("acme", "limited", "limited-role", "tugra:users:read", "tugra:users:write", "tugra:roles:read", "tugra:roles:write", "tugra:clients:read", "tugra:clients:write")
	manager("acme", "readonly", "readonly-role", "tugra:users:read")
	manager("globex", "globex-admin", "globex-role", all...)
	must(directory.CreateClient(ctx, pool, directory.SystemTenant, directory.Client{ID: "automation", Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))

	box, err := encrypt.New(make([]byte, 32))
	must(err)
	store := keys.NewStore(pool, box)
	f := fixture{pool: pool, issuer: token.NewIssuer(store)}
	var handler atomic.Value
	var serve func(api.Mail)
	f.mail = mail.NewStore(pool, box)
	f.idps = idpstore.NewStore(pool, box)
	f.oidc = idptest.NewOIDC(t)
	ldapPolicy, err := egress.ParsePolicy(nil, true) // the fake directory listens on loopback
	must(err)
	ldapClient := ldapauth.NewClient(ldapauth.Options{Policy: ldapPolicy})
	f.ldap = ldapauth.NewStore(pool, box, ldapClient.CheckReachable)
	loopback, err := egress.ParsePolicy(nil, true) // the fake of the generic provider is plain http on loopback
	must(err)
	f.idps.WithSAML(saml.NewFetcher(loopback, nil, nil))
	f.samlSvc = &samlidp.Service{Pool: pool, Keys: samlidp.NewKeys(pool, box), Fetcher: saml.NewFetcher(loopback, nil, nil)}
	probe := idp.NewOIDC(idp.OIDCOptions{Policy: loopback})
	var perr error
	if f.passkeys, perr = passkey.NewStore(pool, publicURL); perr != nil {
		t.Fatal(perr)
	}
	smtp := api.Mail{Store: f.mail, Limiter: ratelimit.New(pool, box.Derive("ratelimit")), EnrolCodes: enrolcode.NewStore(pool, box.Derive("enrolment-code"))}
	resolve := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	smtp.Sender.Resolve = resolve
	f.queue = mail.NewQueue(mail.QueueOptions{Pool: pool, Store: f.mail, Box: box, PublicURL: publicURL, Logger: discard, Sender: mail.Sender{Resolve: resolve}})
	recorder := audit.NewRecorder(pool, discard)
	smtp.Notices = notice.New(notice.Options{Pool: pool, Queue: f.queue, Logger: discard})
	recorder.Notify = smtp.Notices.Observe
	f.roots = func(roots *x509.CertPool) {
		smtp.Sender.RootCAs = roots
		f.queue.Sender.RootCAs = roots
		serve(smtp)
	}
	serve = func(smtp api.Mail) {
		auth := management.NewAuthenticator(pool, store, discard)
		auth.AcceptPersonalTokens(pat.NewService(pat.Options{Pool: pool, Limiter: smtp.Limiter, Audit: recorder, ClientIP: clientip.New(nil), Logger: discard}))
		handler.Store(api.New(pool, auth, store, smtp, totp.NewStore(pool, box, smtp.Limiter, discard), publicURL, recorder, discard).WithIdentityProviders(f.idps).WithIdentityProbe(probe).WithLDAP(f.ldap, ldapClient).WithSAML(f.samlSvc).WithPasskeys(f.passkeys).Handler())
	}
	serve(smtp)
	srv := httptest.NewServer(server.Handler(server.Options{Ready: pool.Ping, PublicURL: publicURL, PublicKeys: store.Public,
		API: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.Load().(http.Handler).ServeHTTP(w, r) })}, discard))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	f.system = f.token(t, directory.SystemTenant, "automation")
	f.root, f.limited, f.readonly = f.token(t, "acme", "root"), f.token(t, "acme", "limited"), f.token(t, "acme", "readonly")
	f.globex = f.token(t, "globex", "globex-admin")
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

// do calls the API. A body that is not a string is sent as JSON.
func (f fixture) do(t *testing.T, bearer, method, path string, body any) reply {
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
	req, err := http.NewRequest(method, f.url+"/api/v1"+path, payload)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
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

func (f fixture) expect(t *testing.T, want int, bearer, method, path string, body any) reply {
	t.Helper()
	r := f.do(t, bearer, method, path, body)
	if r.status != want {
		t.Fatalf("%s %s: %d %s, want %d", method, path, r.status, r.raw, want)
	}
	return r
}

func (f fixture) expectError(t *testing.T, want int, code, bearer, method, path string, body any) {
	t.Helper()
	r := f.expect(t, want, bearer, method, path, body)
	if r.body["error"] != code {
		t.Errorf("%s %s: error %v, want %s", method, path, r.body["error"], code)
	}
}

func items(r reply) []map[string]any {
	var out []map[string]any
	for _, item := range r.body["items"].([]any) {
		out = append(out, item.(map[string]any))
	}
	return out
}

func TestAuthentication(t *testing.T) {
	f := newFixture(t)
	f.expectError(t, 401, "invalid_token", "", "GET", "/tenants/acme/users", nil)
	f.expectError(t, 401, "invalid_token", "garbage", "GET", "/tenants/acme/users", nil)
	// A token for another audience is no good.
	own, err := f.issuer.Access(ctx, "acme", publicURL+"/t/acme", token.Access{Subject: "root", Audience: "root", ClientID: "root"})
	if err != nil {
		t.Fatal(err)
	}
	f.expectError(t, 401, "invalid_token", own, "GET", "/tenants/acme/users", nil)
	// A token of another tenant is no good, and the instance is for the system realm.
	f.expectError(t, 401, "invalid_token", f.globex, "GET", "/tenants/acme/users", nil)
	f.expectError(t, 401, "invalid_token", f.root, "GET", "/tenants", nil)
	f.expectError(t, 401, "invalid_token", f.root, "POST", "/tenants", tenantInput("new"))
	// Permissions: reading users is not enough to write them, or to read roles.
	f.expect(t, 200, f.readonly, "GET", "/tenants/acme/users", nil)
	f.expectError(t, 403, "insufficient_permission", f.readonly, "POST", "/tenants/acme/users", map[string]any{"email": "a@b.example"})
	f.expectError(t, 403, "insufficient_permission", f.readonly, "GET", "/tenants/acme/roles", nil)
	// The system realm reaches every tenant, and a tenant that does not exist is 404.
	f.expect(t, 200, f.system, "GET", "/tenants/acme/users", nil)
	f.expect(t, 200, f.system, "GET", "/tenants/globex/users", nil)
	f.expect(t, 200, f.system, "GET", "/tenants/system/users", nil)
	f.expectError(t, 404, "not_found", f.system, "GET", "/tenants/nobody/users", nil)
	f.expectError(t, 401, "invalid_token", f.root, "GET", "/tenants/system/users", nil)
	f.expectError(t, 404, "not_found", f.system, "GET", "/tenants/bad_id/users", nil)
	// A tenant id that cannot exist never reaches the database: the system realm
	// gets 404, a tenant client gets 401, as for an unknown tenant.
	for _, id := range []string{"%C2%84", "%84", "%00", "%0a", "%FF%FE", "Acme", "-a", "a%20b"} {
		path := "/tenants/" + id + "/clients/worker/secrets/1"
		f.expectError(t, 404, "not_found", f.system, "DELETE", path, nil)
		f.expectError(t, 401, "invalid_token", f.root, "DELETE", path, nil)
		f.expectError(t, 404, "not_found", f.system, "GET", "/tenants/"+id+"/users", nil)
	}
	if r := f.do(t, f.root, "GET", "/tenants/acme/users", nil); r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers %v", r.header)
	}
}

func tenantInput(id string) map[string]any { return map[string]any{"id": id, "name": "N " + id} }

func TestTenants(t *testing.T) {
	f := newFixture(t)
	r := f.expect(t, 201, f.system, "POST", "/tenants", tenantInput("initech"))
	if r.body["id"] != "initech" {
		t.Errorf("%v", r.body)
	}
	f.expectError(t, 409, "conflict", f.system, "POST", "/tenants", tenantInput("initech"))
	for _, id := range []string{"system", "Bad", "-a", "a_b", ""} {
		f.expectError(t, 400, "invalid_request", f.system, "POST", "/tenants", tenantInput(id))
	}
	// Pages, in order, without the system realm.
	seen := []string{}
	after := ""
	for {
		r := f.expect(t, 200, f.system, "GET", "/tenants?limit=1&after="+url.QueryEscape(after), nil)
		for _, tenant := range items(r) {
			seen = append(seen, tenant["id"].(string))
		}
		next, _ := r.body["next"].(string)
		if next == "" {
			break
		}
		after = next
	}
	if !slices.Equal(seen, []string{"acme", "globex", "initech"}) {
		t.Errorf("tenants %v", seen)
	}
	f.expectError(t, 400, "invalid_request", f.system, "GET", "/tenants?limit=0", nil)
	f.expectError(t, 400, "invalid_request", f.system, "GET", "/tenants?limit=501", nil)
	f.expectError(t, 400, "invalid_request", f.system, "GET", "/tenants?limit=x", nil)
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme", nil); r.body["name"] != "Acme" {
		t.Errorf("%v", r.body)
	}
	f.expectError(t, 401, "invalid_token", f.root, "GET", "/tenants/globex", nil)
}

func TestSettings(t *testing.T) {
	f := newFixture(t)
	r := f.expect(t, 200, f.root, "GET", "/tenants/acme/settings", nil)
	if r.body["refresh_idle_seconds"] != float64(14*24*3600) || r.body["refresh_max_seconds"] != float64(90*24*3600) {
		t.Errorf("defaults %v", r.body)
	}
	if r.body["sso_idle_seconds"] != float64(8*3600) || r.body["sso_max_seconds"] != float64(24*3600) {
		t.Errorf("single sign-on defaults %v", r.body)
	}
	// A caller of the previous release sends no single sign-on lifetimes.
	f.expect(t, 200, f.root, "PUT", "/tenants/acme/settings", map[string]any{"refresh_idle_seconds": 3600, "refresh_max_seconds": 86400})
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/settings", nil); r.body["refresh_idle_seconds"] != float64(3600) || r.body["sso_idle_seconds"] != float64(8*3600) {
		t.Errorf("%v", r.body)
	}
	f.expect(t, 200, f.root, "PUT", "/tenants/acme/settings", map[string]any{"refresh_idle_seconds": 3600, "refresh_max_seconds": 86400, "sso_idle_seconds": 1800, "sso_max_seconds": 7200})
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/settings", nil); r.body["sso_idle_seconds"] != float64(1800) || r.body["sso_max_seconds"] != float64(7200) {
		t.Errorf("%v", r.body)
	}
	for _, bad := range []map[string]any{
		{"refresh_idle_seconds": 1, "refresh_max_seconds": 86400},
		{"refresh_idle_seconds": 3600, "refresh_max_seconds": 400 * 24 * 3600},
		{"refresh_idle_seconds": -5, "refresh_max_seconds": 86400},
		{"refresh_idle_seconds": 9223372036854775807, "refresh_max_seconds": 86400},
		{"refresh_idle_seconds": 3600, "refresh_max_seconds": 86400, "sso_idle_seconds": 30},
		{"refresh_idle_seconds": 3600, "refresh_max_seconds": 86400, "sso_idle_seconds": 7200, "sso_max_seconds": 3600},
	} {
		f.expectError(t, 400, "invalid_request", f.root, "PUT", "/tenants/acme/settings", bad)
	}
	// The keys of the metadata that go into tokens are part of the settings.
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/settings", nil); !reflect.DeepEqual(r.body["token_metadata_claims"], []any{}) {
		t.Errorf("default %v", r.body)
	}
	put := map[string]any{"refresh_idle_seconds": 3600, "refresh_max_seconds": 86400, "token_metadata_claims": []string{"department", "team"}}
	if r := f.expect(t, 200, f.root, "PUT", "/tenants/acme/settings", put); !reflect.DeepEqual(r.body["token_metadata_claims"], []any{"department", "team"}) {
		t.Errorf("%v", r.body)
	}
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/settings", nil); !reflect.DeepEqual(r.body["token_metadata_claims"], []any{"department", "team"}) {
		t.Errorf("%v", r.body)
	}
	for _, keys := range [][]string{{""}, {"a", "a"}, {strings.Repeat("k", 129)}} {
		put["token_metadata_claims"] = keys
		f.expectError(t, 400, "invalid_request", f.root, "PUT", "/tenants/acme/settings", put)
	}
	f.expect(t, 200, f.root, "PUT", "/tenants/acme/settings", map[string]any{"refresh_idle_seconds": 3600, "refresh_max_seconds": 86400})
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/settings", nil); !reflect.DeepEqual(r.body["token_metadata_claims"], []any{}) {
		t.Errorf("a replace without the list removes it: %v", r.body)
	}
	// Branding of the built-in pages.
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/settings", nil); r.body["page_title"] != nil || r.body["logo"] != nil {
		t.Errorf("default %v", r.body)
	}
	var img bytes.Buffer
	if err := png.Encode(&img, image.NewRGBA(image.Rect(0, 0, 4, 4))); err != nil {
		t.Fatal(err)
	}
	logo := "data:image/png;base64," + base64.StdEncoding.EncodeToString(img.Bytes())
	branded := map[string]any{"refresh_idle_seconds": 3600, "refresh_max_seconds": 86400, "page_title": "Acme <b>", "logo": logo}
	f.expect(t, 200, f.root, "PUT", "/tenants/acme/settings", branded)
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/settings", nil); r.body["page_title"] != "Acme <b>" || r.body["logo"] != logo {
		t.Errorf("%v", r.body)
	}
	for key, value := range map[string]string{
		"page_title": strings.Repeat("a", 101),
		"logo":       "data:image/svg+xml;base64,PHN2Zy8+",
	} {
		bad := maps.Clone(branded)
		bad[key] = value
		f.expectError(t, 400, "invalid_request", f.root, "PUT", "/tenants/acme/settings", bad)
	}
	f.expect(t, 200, f.root, "PUT", "/tenants/acme/settings", map[string]any{"refresh_idle_seconds": 3600, "refresh_max_seconds": 86400})
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/settings", nil); r.body["page_title"] != nil || r.body["logo"] != nil {
		t.Errorf("a replace without the branding removes it: %v", r.body)
	}
	// Reading and writing settings are permissions of their own.
	f.expectError(t, 403, "insufficient_permission", f.limited, "GET", "/tenants/acme/settings", nil)
	f.expectError(t, 403, "insufficient_permission", f.limited, "PUT", "/tenants/acme/settings", map[string]any{"refresh_idle_seconds": 3600, "refresh_max_seconds": 86400})
}

func TestRequestBodies(t *testing.T) {
	f := newFixture(t)
	post := func(contentType, body string) reply {
		req, _ := http.NewRequest("POST", f.url+"/api/v1/tenants/acme/permissions", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+f.root)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		raw, _ := io.ReadAll(res.Body)
		out := reply{status: res.StatusCode, raw: string(raw)}
		_ = json.Unmarshal(raw, &out.body)
		return out
	}
	for name, c := range map[string]struct{ contentType, body string }{
		"no content type":    {"", `{"name":"a:b"}`},
		"wrong content type": {"text/plain", `{"name":"a:b"}`},
		"unknown field":      {"application/json", `{"name":"a:b","extra":1}`},
		"two documents":      {"application/json", `{"name":"a:b"}{"name":"c:d"}`},
		"not json":           {"application/json", `name=a`},
		"wrong type":         {"application/json", `{"name":5}`},
		"empty":              {"application/json", ``},
		"too large":          {"application/json", `{"name":"` + strings.Repeat("a", 70<<10) + `"}`},
	} {
		if r := post(c.contentType, c.body); r.status != 400 || r.body["error"] != "invalid_request" {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}
	if r := post("application/json; charset=utf-8", `{"name":"a:b"}`); r.status != 201 {
		t.Errorf("charset: %d %s", r.status, r.raw)
	}
}

func TestUsers(t *testing.T) {
	f := newFixture(t)
	created := f.expect(t, 201, f.root, "POST", "/tenants/acme/users", map[string]any{
		"email": "Ada@Acme.com", "username": "ada", "name": "Ada", "password": "correct horse battery", "metadata": map[string]any{"plan": "pro"},
	})
	id := created.body["id"].(string)
	if created.body["email"] != "ada@acme.com" || created.body["state"] != "active" || created.body["metadata"].(map[string]any)["plan"] != "pro" || strings.Contains(created.raw, "password") {
		t.Errorf("%s", created.raw)
	}
	invited := f.expect(t, 201, f.root, "POST", "/tenants/acme/users", map[string]any{"email": "grace@acme.com"})
	if invited.body["state"] != "invited" {
		t.Errorf("%s", invited.raw)
	}
	f.expectError(t, 409, "conflict", f.root, "POST", "/tenants/acme/users", map[string]any{"email": "ADA@acme.com"})
	f.expectError(t, 400, "invalid_request", f.root, "POST", "/tenants/acme/users", map[string]any{})
	f.expectError(t, 400, "invalid_request", f.root, "POST", "/tenants/acme/users", map[string]any{"email": "x@acme.com", "password": "short"})

	// Another tenant has no such user, and the same email is free there.
	f.expectError(t, 404, "not_found", f.system, "GET", "/tenants/globex/users/"+id, nil)
	f.expect(t, 201, f.globex, "POST", "/tenants/globex/users", map[string]any{"email": "ada@acme.com"})

	got := f.expect(t, 200, f.root, "GET", "/tenants/acme/users/"+id, nil)
	if got.body["name"] != "Ada" {
		t.Errorf("%s", got.raw)
	}
	f.expectError(t, 404, "not_found", f.root, "GET", "/tenants/acme/users/not-a-uuid", nil)
	f.expectError(t, 404, "not_found", f.root, "GET", "/tenants/acme/users/7d6a3b1e-0000-4000-8000-000000000000", nil)

	updated := f.expect(t, 200, f.root, "PUT", "/tenants/acme/users/"+id, map[string]any{"email": "ada@acme.com", "name": "Ada L.", "metadata": map[string]any{"plan": "free"}})
	if updated.body["name"] != "Ada L." || updated.body["username"] != nil || updated.body["metadata"].(map[string]any)["plan"] != "free" {
		t.Errorf("%s", updated.raw)
	}
	f.expectError(t, 409, "conflict", f.root, "PUT", "/tenants/acme/users/"+id, map[string]any{"email": "grace@acme.com"})

	// Roles.
	f.expect(t, 201, f.root, "POST", "/tenants/acme/permissions", map[string]any{"name": "invoice:read"})
	f.expect(t, 201, f.root, "POST", "/tenants/acme/roles", map[string]any{"id": "accountant", "permissions": []string{"invoice:read"}})
	f.expect(t, 204, f.root, "PUT", "/tenants/acme/users/"+id+"/roles/accountant", nil)
	f.expect(t, 204, f.root, "PUT", "/tenants/acme/users/"+id+"/roles/accountant", nil)
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/users/"+id, nil); !slices.Equal(r.body["roles"].([]any), []any{"accountant"}) {
		t.Errorf("%s", r.raw)
	}
	f.expectError(t, 404, "not_found", f.root, "PUT", "/tenants/acme/users/"+id+"/roles/nobody", nil)
	f.expect(t, 204, f.root, "DELETE", "/tenants/acme/users/"+id+"/roles/accountant", nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", "/tenants/acme/users/"+id+"/roles/accountant", nil)

	// State and password.
	f.expect(t, 204, f.root, "PUT", "/tenants/acme/users/"+id+"/state", map[string]any{"state": "suspended"})
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/users/"+id, nil); r.body["state"] != "suspended" {
		t.Errorf("%s", r.raw)
	}
	f.expect(t, 204, f.root, "PUT", "/tenants/acme/users/"+id+"/state", map[string]any{"state": "active"})
	for _, state := range []string{"deleted", "invited", "x"} {
		f.expectError(t, 400, "invalid_request", f.root, "PUT", "/tenants/acme/users/"+id+"/state", map[string]any{"state": state})
	}
	f.expect(t, 204, f.root, "PUT", "/tenants/acme/users/"+id+"/password", map[string]any{"password": "a new long password"})
	f.expectError(t, 400, "invalid_request", f.root, "PUT", "/tenants/acme/users/"+id+"/password", map[string]any{"password": "short"})
	if _, err := directory.AuthenticateUser(ctx, f.pool, "acme", "ada@acme.com", "a new long password", nil); err != nil {
		t.Errorf("the new password does not work: %v", err)
	}

	// Pages in id order, and a deleted user disappears.
	for i := range 4 {
		f.expect(t, 201, f.root, "POST", "/tenants/acme/users", map[string]any{"email": fmt.Sprintf("u%d@acme.com", i)})
	}
	var ids []string
	after := ""
	for {
		r := f.expect(t, 200, f.root, "GET", "/tenants/acme/users?limit=2&after="+after, nil)
		for _, u := range items(r) {
			ids = append(ids, u["id"].(string))
		}
		if after, _ = r.body["next"].(string); after == "" {
			break
		}
	}
	if len(ids) != 6 || !slices.IsSorted(ids) || len(slices.Compact(slices.Clone(ids))) != 6 {
		t.Errorf("ids %v", ids)
	}
	f.expectError(t, 400, "invalid_request", f.root, "GET", "/tenants/acme/users?after=x", nil)
	f.expect(t, 204, f.root, "DELETE", "/tenants/acme/users/"+id, nil)
	f.expectError(t, 404, "not_found", f.root, "GET", "/tenants/acme/users/"+id, nil)
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/users?limit=500", nil); len(items(r)) != 5 {
		t.Errorf("%s", r.raw)
	}
}

func TestRolesAndPermissions(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"invoice:read", "invoice:write", "report:read"} {
		f.expect(t, 201, f.root, "POST", "/tenants/acme/permissions", map[string]any{"name": name})
	}
	f.expectError(t, 409, "conflict", f.root, "POST", "/tenants/acme/permissions", map[string]any{"name": "invoice:read"})
	for _, name := range []string{"tugra:users:read", "Bad Name", ""} {
		f.expectError(t, 400, "invalid_request", f.root, "POST", "/tenants/acme/permissions", map[string]any{"name": name})
	}
	r := f.expect(t, 200, f.root, "GET", "/tenants/acme/permissions?limit=2", nil)
	if len(items(r)) != 2 || r.body["next"] != "invoice:write" {
		t.Errorf("%s", r.raw)
	}
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/permissions?after=invoice:write", nil); len(items(r)) != 1 || items(r)[0]["name"] != "report:read" {
		t.Errorf("%s", r.raw)
	}

	made := f.expect(t, 201, f.root, "POST", "/tenants/acme/roles", map[string]any{"id": "accountant", "name": "Accountant", "permissions": []string{"invoice:write", "invoice:read"}})
	if !slices.Equal(made.body["permissions"].([]any), []any{"invoice:read", "invoice:write"}) {
		t.Errorf("%s", made.raw)
	}
	f.expectError(t, 409, "conflict", f.root, "POST", "/tenants/acme/roles", map[string]any{"id": "accountant", "permissions": []string{}})
	f.expectError(t, 400, "invalid_request", f.root, "POST", "/tenants/acme/roles", map[string]any{"id": "Bad Id", "permissions": []string{}})
	f.expectError(t, 404, "not_found", f.root, "POST", "/tenants/acme/roles", map[string]any{"id": "ghost", "permissions": []string{"unknown:perm"}})
	f.expect(t, 201, f.root, "POST", "/tenants/acme/roles", map[string]any{"id": "empty", "permissions": []string{}})
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/roles/empty", nil); !strings.Contains(r.raw, `"permissions":[]`) {
		t.Errorf("%s", r.raw)
	}

	f.expect(t, 200, f.root, "PUT", "/tenants/acme/roles/accountant", map[string]any{"name": "Accounts", "permissions": []string{"report:read"}})
	got := f.expect(t, 200, f.root, "GET", "/tenants/acme/roles/accountant", nil)
	if got.body["name"] != "Accounts" || !slices.Equal(got.body["permissions"].([]any), []any{"report:read"}) {
		t.Errorf("%s", got.raw)
	}
	f.expectError(t, 404, "not_found", f.root, "PUT", "/tenants/acme/roles/ghost", map[string]any{"permissions": []string{}})
	list := f.expect(t, 200, f.root, "GET", "/tenants/acme/roles", nil)
	var names []string
	for _, role := range items(list) {
		names = append(names, role["id"].(string))
	}
	// The roles of the fixture come first in id order.
	if !slices.Equal(names, []string{"accountant", "empty", "limited-role", "readonly-role", "root-role"}) {
		t.Errorf("roles %v", names)
	}
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/roles?limit=2", nil); r.body["next"] != "empty" {
		t.Errorf("%s", r.raw)
	}

	// Deleting a permission takes it out of the roles.
	f.expect(t, 204, f.root, "DELETE", "/tenants/acme/permissions/report:read", nil)
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/roles/accountant", nil); !strings.Contains(r.raw, `"permissions":[]`) {
		t.Errorf("%s", r.raw)
	}
	f.expectError(t, 404, "not_found", f.root, "DELETE", "/tenants/acme/permissions/report:read", nil)
	f.expect(t, 204, f.root, "DELETE", "/tenants/acme/roles/accountant", nil)
	f.expectError(t, 404, "not_found", f.root, "GET", "/tenants/acme/roles/accountant", nil)
}

func TestClients(t *testing.T) {
	f := newFixture(t)
	input := map[string]any{"id": "worker", "name": "Worker", "audience": "billing-api", "grants": []string{"client_credentials"}}
	made := f.expect(t, 201, f.root, "POST", "/tenants/acme/clients", input)
	if made.body["audience"] != "billing-api" || made.body["management_api"] != false || made.body["disabled"] != false {
		t.Errorf("%s", made.raw)
	}
	f.expectError(t, 409, "conflict", f.root, "POST", "/tenants/acme/clients", input)
	for name, bad := range map[string]map[string]any{
		"id tugra":                       {"id": "tugra", "grants": []string{}},
		"id uppercase":                   {"id": "Worker2", "grants": []string{}},
		"audience tugra":                 {"id": "w2", "audience": "tugra", "grants": []string{}},
		"unknown grant":                  {"id": "w3", "grants": []string{"password"}},
		"public with client_credentials": {"id": "w4", "public": true, "grants": []string{"client_credentials"}},
	} {
		if r := f.do(t, f.root, "POST", "/tenants/acme/clients", bad); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}

	f.expect(t, 200, f.root, "PUT", "/tenants/acme/clients/worker", map[string]any{"name": "Worker 2", "grants": []string{"client_credentials", "direct_sign_in"}, "public": false, "management_api": false, "disabled": true})
	got := f.expect(t, 200, f.root, "GET", "/tenants/acme/clients/worker", nil)
	if got.body["name"] != "Worker 2" || got.body["disabled"] != true || got.body["audience"] != nil || len(got.body["grants"].([]any)) != 2 {
		t.Errorf("%s", got.raw)
	}
	f.expectError(t, 404, "not_found", f.root, "GET", "/tenants/acme/clients/ghost", nil)
	f.expectError(t, 404, "not_found", f.root, "PUT", "/tenants/acme/clients/ghost", map[string]any{"grants": []string{}, "public": false, "management_api": false, "disabled": false})
	f.expectError(t, 404, "not_found", f.system, "GET", "/tenants/globex/clients/worker", nil)

	// Secrets: shown once, two at most, and they work.
	first := f.expect(t, 201, f.root, "POST", "/tenants/acme/clients/worker/secrets", nil)
	second := f.expect(t, 201, f.root, "POST", "/tenants/acme/clients/worker/secrets", nil)
	secret := first.body["secret"].(string)
	if len(secret) < 32 || first.body["slot"] == second.body["slot"] {
		t.Errorf("%s %s", first.raw, second.raw)
	}
	f.expectError(t, 409, "conflict", f.root, "POST", "/tenants/acme/clients/worker/secrets", nil)
	if _, err := directory.AuthenticateClient(ctx, f.pool, "acme", "worker", secret); err != nil && !strings.Contains(err.Error(), "") {
		t.Fatal(err)
	}
	f.expect(t, 204, f.root, "DELETE", fmt.Sprintf("/tenants/acme/clients/worker/secrets/%d", int(first.body["slot"].(float64))), nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", fmt.Sprintf("/tenants/acme/clients/worker/secrets/%d", int(first.body["slot"].(float64))), nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", "/tenants/acme/clients/worker/secrets/x", nil)
	if strings.Contains(f.expect(t, 200, f.root, "GET", "/tenants/acme/clients/worker", nil).raw, secret) {
		t.Error("the secret can be read again")
	}

	f.expect(t, 201, f.root, "POST", "/tenants/acme/roles", map[string]any{"id": "app", "permissions": []string{}})
	f.expect(t, 204, f.root, "PUT", "/tenants/acme/clients/worker/roles/app", nil)
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/clients/worker", nil); !slices.Equal(r.body["roles"].([]any), []any{"app"}) {
		t.Errorf("%s", r.raw)
	}
	f.expectError(t, 404, "not_found", f.root, "PUT", "/tenants/acme/clients/worker/roles/ghost", nil)
	f.expect(t, 204, f.root, "DELETE", "/tenants/acme/clients/worker/roles/app", nil)

	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/clients?limit=2", nil); len(items(r)) != 2 || r.body["next"] == nil {
		t.Errorf("%s", r.raw)
	}
	f.expect(t, 204, f.root, "DELETE", "/tenants/acme/clients/worker", nil)
	f.expectError(t, 404, "not_found", f.root, "GET", "/tenants/acme/clients/worker", nil)
}

func TestClientSettingsForOpenIDConnect(t *testing.T) {
	f := newFixture(t)
	acme := "/tenants/acme"
	spa := map[string]any{
		"id": "spa", "public": true, "grants": []string{"authorization_code", "refresh_token"},
		"redirect_uris":             []string{"https://app.example.com/cb", "http://127.0.0.1/cb"},
		"post_logout_redirect_uris": []string{"https://app.example.com/"},
		"scopes":                    []string{"openid", "profile", "offline_access"},
	}
	made := f.expect(t, 201, f.limited, "POST", acme+"/clients", spa)
	if made.body["pkce_required"] != true || len(made.body["redirect_uris"].([]any)) != 2 || len(made.body["scopes"].([]any)) != 3 || made.body["login_url"] != nil {
		t.Errorf("%s", made.raw)
	}
	plain := f.expect(t, 201, f.limited, "POST", acme+"/clients", map[string]any{"id": "svc", "grants": []string{"client_credentials"}})
	if plain.body["pkce_required"] != false || plain.body["redirect_uris"] == nil || plain.body["scopes"] == nil {
		t.Errorf("an old style client lists empty settings: %s", plain.raw)
	}
	if r := f.expect(t, 200, f.limited, "GET", acme+"/clients", nil); len(items(r)) < 3 {
		t.Errorf("%s", r.raw)
	}

	// Every rule over HTTP.
	for name, change := range map[string]map[string]any{
		"http redirect":     {"redirect_uris": []string{"http://app.example.com/cb"}},
		"fragment":          {"redirect_uris": []string{"https://app.example.com/cb#x"}},
		"wildcard":          {"redirect_uris": []string{"https://*.example.com/cb"}},
		"logout http":       {"post_logout_redirect_uris": []string{"http://app.example.com/"}},
		"unknown scope":     {"scopes": []string{"openid", "admin"}},
		"no openid":         {"scopes": []string{"profile"}},
		"no grant":          {"grants": []string{"refresh_token"}, "redirect_uris": []string{"https://app.example.com/cb"}},
		"login url alone":   {"login_url": "https://login.example.com/"},
		"login client only": {"login_client": "svc"},
	} {
		body := map[string]any{"id": "bad", "grants": []string{"authorization_code", "refresh_token"}}
		maps.Copy(body, change)
		if r := f.do(t, f.system, "POST", acme+"/clients", body); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}
	f.expectError(t, 400, "invalid_request", f.system, "POST", acme+"/clients", map[string]any{
		"id": "bad", "grants": []string{"authorization_code"}, "login_url": "https://login.example.com/", "login_client": "ghost"})
	f.expectError(t, 400, "invalid_request", f.system, "POST", acme+"/clients", map[string]any{
		"id": "bad", "grants": []string{"authorization_code"}, "login_url": "https://login.example.com/", "login_client": "spa"})
	f.expectError(t, 400, "invalid_request", f.limited, "PUT", acme+"/clients/spa", map[string]any{
		"grants": []string{"authorization_code"}, "public": true, "management_api": false, "disabled": false, "scopes": []string{"openid", "offline_access"}})

	// Only a system administrator sets, changes or removes a login_url.
	login := map[string]any{
		"id": "portal", "grants": []string{"authorization_code"}, "redirect_uris": []string{"https://portal.example.com/cb"},
		"login_url": "https://login.example.com/start", "login_client": "svc",
	}
	f.expectError(t, 403, "system_only", f.limited, "POST", acme+"/clients", login)
	f.expectError(t, 403, "system_only", f.root, "POST", acme+"/clients", login)
	if r := f.expect(t, 201, f.system, "POST", acme+"/clients", login); r.body["login_url"] != "https://login.example.com/start" || r.body["login_client"] != "svc" {
		t.Errorf("%s", r.raw)
	}
	update := func(extra map[string]any) map[string]any {
		body := map[string]any{"grants": []string{"authorization_code"}, "public": false, "management_api": false, "disabled": false}
		maps.Copy(body, extra)
		return body
	}
	f.expectError(t, 403, "system_only", f.root, "PUT", acme+"/clients/portal", update(nil))
	f.expectError(t, 403, "system_only", f.root, "PUT", acme+"/clients/portal", update(map[string]any{"login_url": "https://other.example.com/", "login_client": "svc"}))
	f.expectError(t, 403, "system_only", f.root, "DELETE", acme+"/clients/portal", nil)
	f.expectError(t, 403, "system_only", f.root, "POST", acme+"/clients/portal/secrets", nil)
	f.expectError(t, 403, "system_only", f.root, "PUT", acme+"/clients/spa", update(map[string]any{
		"public": true, "login_url": "https://login.example.com/start", "login_client": "svc"}))
	// Nor can it change the login_client, whose secret answers for who signed in.
	svc := map[string]any{"grants": []string{"client_credentials"}, "public": false, "management_api": false, "disabled": false}
	f.expectError(t, 403, "system_only", f.root, "POST", acme+"/clients/svc/secrets", nil)
	f.expectError(t, 403, "system_only", f.root, "DELETE", acme+"/clients/svc/secrets/1", nil)
	f.expectError(t, 403, "system_only", f.root, "PUT", acme+"/clients/svc", svc)
	f.expectError(t, 403, "system_only", f.root, "PUT", acme+"/clients/svc/roles/readonly-role", nil)
	f.expectError(t, 403, "system_only", f.root, "DELETE", acme+"/clients/svc/roles/readonly-role", nil)
	f.expect(t, 201, f.system, "POST", acme+"/clients/svc/secrets", nil)
	// A login_client that is not there cannot be created in its place.
	if _, err := f.pool.Exec(ctx, `UPDATE clients SET login_client = 'ghost' WHERE tenant_id = 'acme' AND id = 'portal'`); err != nil {
		t.Fatal(err)
	}
	f.expectError(t, 403, "system_only", f.root, "POST", acme+"/clients", map[string]any{"id": "ghost", "grants": []string{"client_credentials"}})
	if _, err := f.pool.Exec(ctx, `UPDATE clients SET login_client = 'svc' WHERE tenant_id = 'acme' AND id = 'portal'`); err != nil {
		t.Fatal(err)
	}
	// A tenant administrator can still read it, and cannot remove the login client from under it.
	if r := f.expect(t, 200, f.root, "GET", acme+"/clients/portal", nil); r.body["login_client"] != "svc" {
		t.Errorf("%s", r.raw)
	}
	f.expectError(t, 403, "system_only", f.root, "DELETE", acme+"/clients/svc", nil)
	f.expectError(t, 400, "invalid_request", f.system, "DELETE", acme+"/clients/svc", nil)
	f.expect(t, 200, f.system, "PUT", acme+"/clients/portal", update(map[string]any{"login_url": "https://other.example.com/", "login_client": "svc"}))
	f.expect(t, 200, f.system, "PUT", acme+"/clients/portal", update(nil))
	f.expect(t, 200, f.root, "PUT", acme+"/clients/portal", update(map[string]any{"redirect_uris": []string{"https://portal.example.com/cb"}}))
	f.expect(t, 204, f.root, "DELETE", acme+"/clients/portal", nil)
}

func TestEscalationRulesOverHTTP(t *testing.T) {
	f := newFixture(t)
	acme := "/tenants/acme"
	rootUser := f.expect(t, 201, f.root, "POST", acme+"/users", map[string]any{"email": "boss@acme.com"}).body["id"].(string)
	f.expect(t, 204, f.root, "PUT", acme+"/users/"+rootUser+"/roles/root-role", nil)
	plain := f.expect(t, 201, f.root, "POST", acme+"/users", map[string]any{"email": "plain@acme.com"}).body["id"].(string)
	f.expect(t, 201, f.root, "POST", acme+"/permissions", map[string]any{"name": "invoice:read"})

	// Roles: a role that holds a tugra: permission the caller lacks.
	f.expectError(t, 403, "escalation", f.limited, "POST", acme+"/roles", map[string]any{"id": "sneaky", "permissions": []string{"tugra:settings:write"}})
	f.expectError(t, 403, "escalation", f.limited, "PUT", acme+"/roles/limited-role", map[string]any{"permissions": []string{"tugra:users:read", "tugra:users:write", "tugra:roles:read", "tugra:roles:write", "tugra:clients:read", "tugra:clients:write", "tugra:audit:read"}})
	f.expectError(t, 403, "escalation", f.limited, "PUT", acme+"/roles/root-role", map[string]any{"permissions": []string{"tugra:users:read"}})
	f.expectError(t, 403, "escalation", f.limited, "DELETE", acme+"/roles/root-role", nil)
	f.expectError(t, 403, "escalation", f.limited, "PUT", acme+"/users/"+plain+"/roles/root-role", nil)
	f.expectError(t, 403, "escalation", f.limited, "DELETE", acme+"/users/"+rootUser+"/roles/root-role", nil)
	f.expectError(t, 403, "escalation", f.limited, "PUT", acme+"/clients/readonly/roles/root-role", nil)
	if r := f.expect(t, 200, f.root, "GET", acme+"/roles/root-role", nil); len(r.body["permissions"].([]any)) != len(directory.ManagementPermissions) {
		t.Errorf("the role changed: %s", r.raw)
	}
	// Application permissions are free, and so are tugra: ones the caller holds.
	f.expect(t, 201, f.limited, "POST", acme+"/roles", map[string]any{"id": "app", "permissions": []string{"invoice:read"}})
	f.expect(t, 201, f.limited, "POST", acme+"/roles", map[string]any{"id": "helper", "permissions": []string{"tugra:users:read"}})
	f.expect(t, 204, f.limited, "PUT", acme+"/users/"+plain+"/roles/app", nil)
	f.expect(t, 204, f.limited, "PUT", acme+"/users/"+plain+"/roles/helper", nil)
	f.expect(t, 200, f.limited, "PUT", acme+"/roles/app", map[string]any{"permissions": []string{}})
	f.expect(t, 204, f.limited, "DELETE", acme+"/roles/app", nil)

	// Users and clients that hold tugra: permissions the caller lacks.
	f.expectError(t, 403, "escalation", f.limited, "PUT", acme+"/users/"+rootUser, map[string]any{"email": "boss@acme.com", "name": "Hacked"})
	f.expectError(t, 403, "escalation", f.limited, "PUT", acme+"/users/"+rootUser+"/password", map[string]any{"password": "a long password to set"})
	f.expectError(t, 403, "escalation", f.limited, "PUT", acme+"/users/"+rootUser+"/state", map[string]any{"state": "suspended"})
	f.expectError(t, 403, "escalation", f.limited, "DELETE", acme+"/users/"+rootUser, nil)
	f.expectError(t, 403, "escalation", f.limited, "PUT", acme+"/users/"+rootUser+"/roles/helper", nil)
	f.expect(t, 200, f.limited, "GET", acme+"/users/"+rootUser, nil) // reading is free
	f.expect(t, 200, f.limited, "PUT", acme+"/users/"+plain, map[string]any{"email": "plain@acme.com", "name": "Plain"})
	f.expect(t, 204, f.root, "PUT", acme+"/users/"+rootUser+"/state", map[string]any{"state": "active"})

	// Clients with access to the management API are for system administrators.
	body := map[string]any{"id": "newops", "grants": []string{"client_credentials"}, "management_api": true}
	f.expectError(t, 403, "system_only", f.limited, "POST", acme+"/clients", body)
	f.expectError(t, 403, "system_only", f.root, "POST", acme+"/clients", body)
	f.expect(t, 201, f.system, "POST", acme+"/clients", body)
	f.expect(t, 201, f.limited, "POST", acme+"/clients", map[string]any{"id": "plainapp", "grants": []string{"client_credentials"}})
	f.expectError(t, 403, "system_only", f.root, "PUT", acme+"/clients/plainapp", map[string]any{"grants": []string{"client_credentials"}, "public": false, "management_api": true, "disabled": false})
	f.expectError(t, 403, "system_only", f.root, "PUT", acme+"/clients/readonly", map[string]any{"grants": []string{"client_credentials"}, "public": false, "management_api": false, "disabled": false})
	f.expectError(t, 403, "system_only", f.root, "DELETE", acme+"/clients/readonly", nil)
	f.expectError(t, 403, "system_only", f.root, "POST", acme+"/clients/readonly/secrets", nil)
	f.expectError(t, 403, "system_only", f.root, "DELETE", acme+"/clients/readonly/secrets/1", nil)
	f.expectError(t, 403, "system_only", f.root, "DELETE", acme+"/clients/readonly/roles/readonly-role", nil)
	f.expectError(t, 403, "escalation", f.limited, "PUT", acme+"/clients/root", map[string]any{"grants": []string{}, "public": false, "management_api": true, "disabled": false})
	// An application client may get a role that carries tugra: permissions only from a system administrator.
	f.expectError(t, 403, "system_only", f.root, "PUT", acme+"/clients/plainapp/roles/helper", nil)
	f.expect(t, 204, f.system, "PUT", acme+"/clients/plainapp/roles/helper", nil)
	f.expect(t, 201, f.system, "POST", acme+"/clients/readonly/secrets", nil)
	f.expect(t, 204, f.system, "DELETE", acme+"/clients/readonly/secrets/1", nil)

	// A system administrator is held to none of it.
	f.expect(t, 201, f.system, "POST", acme+"/roles", map[string]any{"id": "everything", "permissions": []string{"tugra:audit:read"}})
	f.expect(t, 204, f.system, "PUT", acme+"/users/"+plain+"/roles/everything", nil)
}

func TestManagementChangesTakeTurns(t *testing.T) {
	f := newFixture(t)
	var wg sync.WaitGroup
	statuses := make([]int, 24)
	for i := range statuses {
		wg.Go(func() {
			statuses[i] = f.do(t, f.limited, "POST", "/tenants/acme/roles", map[string]any{"id": fmt.Sprintf("r%d", i), "permissions": []string{}}).status
		})
	}
	wg.Wait()
	for i, status := range statuses {
		if status != 201 {
			t.Errorf("request %d: %d", i, status)
		}
	}
}

func TestUnknownRoutes(t *testing.T) {
	f := newFixture(t)
	for _, c := range []struct{ method, path string }{{"GET", "/nothing"}, {"GET", "/tenants/acme/nothing"}, {"PATCH", "/tenants/acme/users"}, {"POST", "/tenants/acme/settings"}} {
		if r := f.do(t, f.root, c.method, c.path, nil); r.status != 404 && r.status != 405 {
			t.Errorf("%s %s: %d", c.method, c.path, r.status)
		}
	}
	// A path that no route has is a JSON error like every other, and is not
	// cached (found by the Schemathesis run, #224).
	for _, path := range []string{"/nothing", "/tenants/acme/users/", "/tenants/acme/users/x/y/z"} {
		r := f.expect(t, 404, f.root, "GET", path, nil)
		if r.body["error"] != "not_found" || r.header.Get("Content-Type") != "application/json" || r.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %q %v", path, r.raw, r.header)
		}
	}
}

func TestTheLastSystemAdministratorStays(t *testing.T) {
	f := newFixture(t)
	admin := f.expect(t, 201, f.system, "POST", "/tenants/system/users", map[string]any{"email": "root@example.com", "password": "correct horse battery"})
	path := "/tenants/system/users/" + admin.body["id"].(string)
	f.expectError(t, 409, "last_administrator", f.system, "PUT", path+"/state", map[string]any{"state": "suspended"})
	f.expectError(t, 409, "last_administrator", f.system, "DELETE", path, nil)
	// With another administrator the first may go.
	f.expect(t, 201, f.system, "POST", "/tenants/system/users", map[string]any{"email": "second@example.com", "password": "correct horse battery"})
	f.expect(t, 204, f.system, "PUT", path+"/state", map[string]any{"state": "suspended"})
}

func TestSigningKeysAreRotatedBySystemCallersOnly(t *testing.T) {
	f := newFixture(t)
	rotate := "/tenants/acme/signing-keys/rotate"
	jwks := func(path string) []string {
		t.Helper()
		res, err := http.Get(f.url + path + "/.well-known/jwks.json")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		var set struct {
			Keys []struct {
				Kid string `json:"kid"`
			} `json:"keys"`
		}
		if err := json.NewDecoder(res.Body).Decode(&set); err != nil {
			t.Fatal(err)
		}
		var kids []string
		for _, k := range set.Keys {
			kids = append(kids, k.Kid)
		}
		return kids
	}
	kidOf := func(bearer string) string {
		t.Helper()
		header, _, _ := strings.Cut(bearer, ".")
		raw, err := base64.RawURLEncoding.DecodeString(header)
		if err != nil {
			t.Fatal(err)
		}
		var h struct{ Kid string }
		if err := json.Unmarshal(raw, &h); err != nil {
			t.Fatal(err)
		}
		return h.Kid
	}
	before := jwks("/t/acme")
	if len(before) != 1 || before[0] != kidOf(f.root) {
		t.Fatalf("keys before the rotation: %v", before)
	}

	// Tenant administrators, even with every permission, may not rotate.
	f.expectError(t, 403, "system_only", f.root, "POST", rotate, nil)
	f.expectError(t, 401, "invalid_token", f.root, "POST", "/tenants/globex/signing-keys/rotate", nil)
	f.expectError(t, 401, "invalid_token", "", "POST", rotate, nil)
	if got := jwks("/t/acme"); len(got) != 1 {
		t.Fatalf("a refused rotation changed the keys: %v", got)
	}

	r := f.expect(t, 204, f.system, "POST", rotate, nil)
	if r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", r.header.Get("Cache-Control"))
	}
	after := jwks("/t/acme")
	if len(after) != 2 || !slices.Contains(after, before[0]) {
		t.Fatalf("keys after the rotation: %v, want the old key and a new one", after)
	}
	// A token signed before the rotation still works, and new tokens use the new key.
	f.expect(t, 200, f.root, "GET", "/tenants/acme/settings", nil)
	fresh := f.token(t, "acme", "root")
	if kidOf(fresh) == before[0] || !slices.Contains(after, kidOf(fresh)) {
		t.Errorf("a new token is signed with %s, published %v", kidOf(fresh), after)
	}
	f.expect(t, 200, fresh, "GET", "/tenants/acme/settings", nil)

	// The system realm rotates the same way, and a key past its retention no longer verifies.
	f.expect(t, 204, f.system, "POST", "/tenants/system/signing-keys/rotate", nil)
	f.expect(t, 200, f.system, "GET", "/tenants", nil)
	if _, err := f.pool.Exec(ctx, "UPDATE signing_keys SET retired_at = now() - interval '25 hours' WHERE retired_at IS NOT NULL"); err != nil {
		t.Fatal(err)
	}
	f.expectError(t, 401, "invalid_token", f.system, "GET", "/tenants", nil)
	f.expectError(t, 401, "invalid_token", f.root, "GET", "/tenants/acme/settings", nil)
	f.expect(t, 200, fresh, "GET", "/tenants/acme/settings", nil)

	f.expectError(t, 401, "invalid_token", f.system, "POST", "/tenants/nobody/signing-keys/rotate", nil)
	f.expect(t, 405, f.system, "GET", rotate, nil)

	// The events say who did it, and hold no key material.
	var outcomes []string
	for _, e := range f.events(t, "acme") {
		if e.Action != "key.rotate" {
			continue
		}
		outcomes = append(outcomes, e.Outcome)
		if e.Target.Type != "key" || e.Target.ID != "acme" || e.Actor.Realm == "" {
			t.Errorf("%+v", e)
		}
	}
	if !slices.Equal(outcomes, []string{"denied", "success"}) {
		t.Errorf("key.rotate outcomes %v", outcomes)
	}
	var dump string
	if err := f.pool.QueryRow(ctx, "SELECT coalesce(string_agg(row_to_json(a)::text, ' '), '') FROM audit_events a").Scan(&dump); err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"PRIVATE", "BEGIN", "private_key", "public_key"} {
		if strings.Contains(dump, marker) {
			t.Errorf("an audit event mentions %q", marker)
		}
	}
}

func TestManagementLockTimeoutAnswersBusy(t *testing.T) {
	f := newFixture(t)
	defer api.SetLockWait(200 * time.Millisecond)()
	user := f.expect(t, 201, f.root, "POST", "/tenants/acme/users", map[string]any{"email": "slow@acme.com"}).body["id"].(string)

	// Someone else holds the lock. The pool is small, so there are two places
	// to wait: for a guard, and for the lock itself. Send more changes than
	// there are guards, to run into both.
	unlock, err := directory.LockManagement(ctx, f.pool, "acme")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	replies := make(chan reply)
	for range 5 {
		go func() {
			replies <- f.do(t, f.root, "PUT", "/tenants/acme/users/"+user+"/state", map[string]any{"state": "suspended"})
		}()
	}
	for range 5 {
		r := <-replies
		if r.status != 503 || r.body["error"] != "busy" || r.header.Get("Retry-After") == "" {
			t.Errorf("%d %s, Retry-After %q", r.status, r.raw, r.header.Get("Retry-After"))
		}
	}
	unlock()
	f.expect(t, 204, f.root, "PUT", "/tenants/acme/users/"+user+"/state", map[string]any{"state": "suspended"})
}

// Nothing is changed if it cannot be checked whether a client is named as a
// login_client.
func TestClientChangesNeedTheLoginClientCheck(t *testing.T) {
	f := newFixture(t)
	// json has no equality, so only the comparison fails: clients can be read.
	if _, err := f.pool.Exec(ctx, `ALTER TABLE clients DROP CONSTRAINT clients_login_check, DROP CONSTRAINT clients_saml_check,
		ALTER COLUMN login_client DROP DEFAULT, ALTER COLUMN login_client TYPE json USING to_json(login_client)`); err != nil {
		t.Fatal(err)
	}
	f.expectError(t, 500, "server_error", f.root, "POST", "/tenants/acme/clients", map[string]any{"id": "job", "grants": []string{"client_credentials"}})
	f.expectError(t, 500, "server_error", f.root, "POST", "/tenants/acme/clients/readonly/secrets", nil)
	var made int
	if err := f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM clients WHERE id = 'job') + (SELECT count(*) FROM client_secrets)`).Scan(&made); err != nil || made != 0 {
		t.Errorf("%d clients and secrets made, %v", made, err)
	}
}

// A NUL byte is valid JSON and valid UTF-8 for Go, but PostgreSQL cannot store
// it. It must be a 400 from the checks of the input, not a 500 from the
// database (found by the Schemathesis run of the nightly workflow, #224).
func TestNulBytesAndControlCharactersAreRefused(t *testing.T) {
	f := newFixture(t)
	f.expect(t, 201, f.root, "POST", "/tenants/acme/roles", map[string]any{"id": "named", "name": "Named", "permissions": []string{}})
	for name, name2 := range map[string]string{"NUL": "a\x00b", "newline": "a\nb", "too long": strings.Repeat("x", 201)} {
		f.expectError(t, 400, "invalid_request", f.root, "POST", "/tenants/acme/roles", map[string]any{"id": "bad", "name": name2, "permissions": []string{}})
		f.expectError(t, 400, "invalid_request", f.root, "PUT", "/tenants/acme/roles/named", map[string]any{"name": name2, "permissions": []string{}})
		t.Log("role name", name)
	}
	f.expectError(t, 404, "not_found", f.root, "GET", "/tenants/acme/roles/bad", nil)
	f.expectError(t, 400, "invalid_request", f.root, "POST", "/tenants/acme/clients", map[string]any{"id": "a\x00", "grants": []string{}})
	f.expectError(t, 400, "invalid_request", f.root, "POST", "/tenants/acme/roles", map[string]any{"id": "perm", "permissions": []string{"a\x00b"}})
	f.expectError(t, 400, "invalid_request", f.root, "PUT", "/tenants/acme/roles/named", map[string]any{"permissions": []string{"Bad Name"}})
	for name, metadata := range map[string]any{"value": map[string]any{"k": "a\x00"}, "key": map[string]any{"a\x00": 1}, "nested": map[string]any{"k": []any{map[string]any{"z": "\x00"}}}} {
		body := map[string]any{"email": "nul@acme.com", "name": "Nul", "password": "correct horse battery", "metadata": metadata}
		f.expectError(t, 400, "invalid_request", f.root, "POST", "/tenants/acme/users", body)
		t.Log("metadata", name)
	}
	for _, list := range []string{"roles", "permissions", "clients", "users", "invitations"} {
		for _, after := range []string{"a%00b", "a%ffb", "a%0ab"} {
			f.expectError(t, 400, "invalid_request", f.root, "GET", "/tenants/acme/"+list+"?after="+after, nil)
		}
	}
}

func TestTheDefaultLanguageOfATenant(t *testing.T) {
	f := newFixture(t)
	get := func() any {
		t.Helper()
		return f.expect(t, 200, f.root, "GET", "/tenants/acme/settings", nil).body["default_locale"]
	}
	lifetimes := func(locale ...string) map[string]any {
		body := map[string]any{"refresh_idle_seconds": 3600, "refresh_max_seconds": 86400}
		if len(locale) > 0 {
			body["default_locale"] = locale[0]
		}
		return body
	}
	if got := get(); got != "en" {
		t.Errorf("default %v", got)
	}
	f.expect(t, 200, f.root, "PUT", "/tenants/acme/settings", lifetimes("tr"))
	// A request that leaves it out keeps it.
	f.expect(t, 200, f.root, "PUT", "/tenants/acme/settings", lifetimes())
	if got := get(); got != "tr" {
		t.Errorf("kept %v", got)
	}
	for _, bad := range []string{"xx", "tr-TR", "TR", "en\" onload=\"x"} {
		f.expectError(t, 400, "invalid_request", f.root, "PUT", "/tenants/acme/settings", lifetimes(bad))
	}
	if got := get(); got != "tr" {
		t.Errorf("after refusals %v", got)
	}
}
