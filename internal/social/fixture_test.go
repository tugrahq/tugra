package social_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/enrolcode/enrolcodetest"
	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idp/idptest"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/notice/noticetest"
	"github.com/tugrahq/tugra/internal/oauth"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/social"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/token"
	"github.com/tugrahq/tugra/internal/totp"
	"github.com/tugrahq/tugra/internal/totp/totptest"
)

const (
	corpSlug  = "corp"
	publicURL = "https://id.example.com"
	appBack   = "https://app.example.com/callback"
	appVerify = "a-verifier-of-at-least-43-characters-0123456789"
)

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

// fixture serves the sign-in with Google and Apple of tenants acme and globex
// against the fake provider, with the real authorization endpoint, the sign-in
// page, the second factor and the token endpoint.
type fixture struct {
	t       *testing.T
	url     string
	pool    *pgxpool.Pool
	fake    *idptest.Fake
	oidc    *idptest.OIDC
	idps    *idpstore.Store
	logs    *syncBuffer
	sso     *sso.Service
	keys    *keys.Store
	factors *totp.Store
	kit     *enrolcodetest.Kit
	inbox   *noticetest.Inbox
	limiter *ratelimit.Limiter
	secret  string
	tokens  *onetime.Store
	box     *encrypt.Box
	// provider swaps the registry that the endpoint uses (nil: the fake's).
	registry idp.Registry
	// observed are the results that were counted.
	mu       sync.Mutex
	observed []string
	// notified are the results of the notifications that were counted.
	notified []string
	// status of what the flow was told, for the Apple name test.
	logger *slog.Logger
	// override of the continuation, for tests of a failing app.
}

type registryFunc func(string) (idp.Provider, bool)

func (f registryFunc) Provider(name string) (idp.Provider, bool) { return f(name) }

func newFixture(t *testing.T, mods ...func(*server.Options)) *fixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{t: t, logs: &syncBuffer{}}
	f.logger = slog.New(slog.NewJSONHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	discard := slog.New(slog.DiscardHandler)
	pool, err := db.Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	f.pool = pool
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.Migrate(ctx, pool))
	must(directory.CreateTenant(ctx, pool, "acme", "Acme"))
	must(directory.CreateTenant(ctx, pool, "globex", "Globex"))
	code := []string{directory.GrantAuthorizationCode, directory.GrantRefreshToken}
	scopes := []string{"openid", "profile", "email", "offline_access"}
	for _, tenant := range []string{"acme", "globex"} {
		must(directory.CreateClient(ctx, pool, tenant, directory.Client{ID: "web", Grants: code, RedirectURIs: []string{appBack}, Scopes: scopes}))
	}
	f.secret = directory.NewSecret()
	_, err = directory.AddClientSecret(ctx, pool, "acme", "web", f.secret)
	must(err)
	must(directory.CreateClient(ctx, pool, "acme", directory.Client{
		ID: "custom", Grants: code, RedirectURIs: []string{appBack}, Scopes: scopes, LoginURL: "https://login.example.com/start", LoginClient: "web",
	}))

	box, err := encrypt.New(make([]byte, 32))
	must(err)
	f.box = box
	f.sso, err = sso.NewService(pool, publicURL)
	must(err)
	f.keys = keys.NewStore(pool, box)
	f.limiter = ratelimit.New(pool, box.Derive("ratelimit"))
	resolver := clientip.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	logins := login.NewStore(pool)
	recorder := audit.NewRecorder(pool, discard)
	f.inbox = noticetest.Attach(t, pool, recorder)
	f.factors = totp.NewStore(pool, box, f.limiter, discard).WithClock(totptest.Now)
	f.kit = enrolcodetest.OnInbox(pool, box, f.limiter, f.inbox)
	f.tokens = onetime.New(pool)
	loopback, err := egress.ParsePolicy(nil, true) // the fake of the generic provider is plain http on loopback
	must(err)
	f.idps = idpstore.NewStore(pool, box).WithOutbound(loopback).WithSAML(saml.NewFetcher(loopback, nil, nil))
	f.fake = idptest.New(t)
	f.oidc = idptest.NewOIDC(t)
	for _, tenant := range []string{"acme", "globex"} {
		f.oidc.RegisterRedirect(publicURL + "/t/" + tenant + "/login/social/" + corpSlug + "/callback")
	}
	for _, tenant := range []string{"acme", "globex"} {
		for _, p := range []string{"google", "apple", "microsoft", "github"} {
			f.fake.RegisterRedirect(publicURL + "/t/" + tenant + "/login/social/" + p + "/callback")
		}
	}
	f.configure("acme", "google", false)
	f.configure("acme", "apple", false)

	second := login.NewSecondFactor(login.SecondOptions{
		Pool: pool, Factors: f.factors, Steps: f.tokens, Enrol: f.kit.Service, SSO: f.sso, Audit: recorder,
		PublicURL: publicURL, CSRFKeys: box.DeriveAll("login-csrf"), Logger: f.logger,
	})
	authorize := oauth.NewAuthorizeEndpoint(oauth.AuthorizeOptions{
		Pool: pool, SSO: f.sso, Logins: logins, Codes: oauth.NewCodes(pool), Audit: recorder, Limiter: f.limiter, ClientIP: resolver,
		Logger: f.logger, Challenges: f.tokens, Second: second, Keys: f.keys.Public, Providers: f.idps.Enabled,
	})
	pages := login.NewPages(login.Options{
		Pool: pool, Second: second, Store: logins, Authenticator: signin.NewAuthenticator(pool, f.limiter, f.logger), SSO: f.sso, Audit: recorder,
		ClientIP: resolver, PublicURL: publicURL, CSRFKeys: box.DeriveAll("login-csrf"), Logger: f.logger, Continue: authorize.Continue,
		Providers: func(ctx context.Context, tenant string) []login.Button {
			buttons, _ := f.idps.Buttons(ctx, tenant)
			out := make([]login.Button, len(buttons))
			for i, b := range buttons {
				out[i] = login.Button{Key: b.Key, Label: b.Label}
			}
			return out
		},
	})
	registry := registryFunc(func(name string) (idp.Provider, bool) {
		if f.registry != nil {
			return f.registry.Provider(name)
		}
		return f.fake.Registry().Provider(name)
	})
	flow := social.New(social.Options{
		Pool: pool, Providers: registry, OIDC: idp.NewOIDC(idp.OIDCOptions{Policy: loopback}), Store: f.idps, Logins: logins, Tokens: f.tokens, SSO: f.sso, Second: second, Box: box,
		Audit: recorder, Limiter: f.limiter, ClientIP: resolver, Continue: authorize.Continue, Deny: authorize.Deny,
		Observe: func(provider, result string) {
			f.mu.Lock()
			f.observed = append(f.observed, provider+"/"+result)
			f.mu.Unlock()
		},
		ObserveNotification: func(event, result string) {
			f.mu.Lock()
			f.notified = append(f.notified, event+"/"+result)
			f.mu.Unlock()
		},
		Logger: f.logger,
	})
	account := login.NewAccount(login.AccountOptions{
		Pool: pool, Factors: f.factors, Authenticator: signin.NewAuthenticator(pool, f.limiter, f.logger), SSO: f.sso, Audit: recorder,
		ClientIP: resolver, Enrol: f.kit.Service, Links: flow, PublicURL: publicURL, CSRFKeys: box.DeriveAll("account-csrf"), Logger: f.logger,
	})
	issuer := token.NewIssuer(f.keys)
	tokenEndpoint := oauth.NewTokenEndpoint(oauth.TokenOptions{
		Pool: pool, Issuer: issuer, Sessions: session.NewService(pool, box, issuer), Codes: oauth.NewCodes(pool), Limiter: f.limiter,
		ClientIP: resolver, Audit: recorder, Logger: f.logger,
	})
	opts := server.Options{
		Ready: pool.Ping, PublicURL: publicURL, PublicKeys: f.keys.Public, Authorize: authorize.Serve, AdvertiseCodeFlow: true,
		Token: tokenEndpoint.Serve, LoginPage: pages.Show, LoginSubmit: pages.Submit, LoginMFAPage: second.Show, LoginMFASubmit: second.Submit,
		SocialStart: flow.Start, SocialCallback: flow.Callback, SocialContinue: flow.Continue, SocialNotify: flow.Notify, SAMLACS: flow.ACS, SAMLMetadata: flow.Metadata,
		AccountPage: account.ShowHome, AccountSubmit: account.SubmitHome,
		AllowOrigin: func(context.Context, string, string) (bool, error) { return false, nil },
	}
	for _, m := range mods {
		m(&opts)
	}
	srv := httptest.NewServer(server.Handler(opts, f.logger))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

// configure gives a tenant the settings of a provider that the fake accepts.
func (f *fixture) configure(tenant, provider string, signUp bool) {
	f.t.Helper()
	cc := f.fake.Config(provider)
	cfg := idpstore.Config{Provider: provider, ClientID: cc.ClientID, Enabled: true, AllowSignUp: signUp, ClientSecret: cc.ClientSecret, TeamID: cc.TeamID, KeyID: cc.KeyID, PrivateKey: cc.PrivateKey}
	if err := f.idps.Put(context.Background(), tenant, cfg); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) setEnabled(tenant, provider string, enabled bool) {
	f.t.Helper()
	if _, err := f.pool.Exec(context.Background(), `UPDATE identity_providers SET enabled = $3 WHERE tenant_id = $1 AND provider = $2`, tenant, provider, enabled); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) results() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.observed...)
}

func (f *fixture) user(tenant string, p directory.Profile, password string) directory.User {
	f.t.Helper()
	u, err := directory.CreateUser(context.Background(), f.pool, tenant, directory.NewUser{Profile: p, Password: password})
	if err != nil {
		f.t.Fatal(err)
	}
	return u
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.pool.Exec(context.Background(), query, args...); err != nil {
		f.t.Fatal(err)
	}
}

// reply is what a server answered.
type reply struct {
	*http.Response
	body string
}

func (r reply) location() *url.URL {
	u, err := url.Parse(r.Header.Get("Location"))
	if err != nil {
		panic(err)
	}
	return u
}

// browser is a browser that holds cookies by name and sends them to a path
// below the issuer, as the cookies of Tugra are.
type browser struct {
	f   *fixture
	jar map[string]*http.Cookie
}

func (f *fixture) browser() *browser { return &browser{f: f, jar: map[string]*http.Cookie{}} }

// target maps an address of the public URL to the test server.
func (b *browser) target(raw string) string {
	if rest, ok := strings.CutPrefix(raw, publicURL); ok {
		return b.f.url + rest
	}
	return raw
}

type visit struct {
	form url.Values
	// crossSite sends no cookie of the SameSite=Lax kind, as the browser does at
	// a POST that another site made.
	crossSite bool
	header    http.Header
}

func (b *browser) get(raw string) reply { return b.do(http.MethodGet, raw, visit{}) }

func (b *browser) do(method, raw string, v visit) reply {
	b.f.t.Helper()
	var body io.Reader
	if v.form != nil {
		body = strings.NewReader(v.form.Encode())
	}
	req, err := http.NewRequest(method, b.target(raw), body)
	if err != nil {
		b.f.t.Fatal(err)
	}
	if v.form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, vals := range v.header {
		req.Header[k] = vals
	}
	if !v.crossSite {
		for _, c := range b.jar {
			req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
		}
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		b.f.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	data, _ := io.ReadAll(res.Body)
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(b.jar, c.Name)
		} else {
			b.jar[c.Name] = c
		}
	}
	return reply{res, string(data)}
}

// authorizeURL is an authorization request of the web client.
func authorizeURL(extra ...string) string {
	q := url.Values{
		"client_id": {"web"}, "redirect_uri": {appBack}, "response_type": {"code"}, "scope": {"openid profile email offline_access"},
		"state": {"xyz"}, "nonce": {"n-0S6_WzA2Mj"}, "code_challenge": {challengeOf(appVerify)}, "code_challenge_method": {"S256"},
	}
	for i := 0; i < len(extra); i += 2 {
		if extra[i+1] == "-" {
			q.Del(extra[i])
		} else {
			q.Set(extra[i], extra[i+1])
		}
	}
	return publicURL + "/t/acme/authorize?" + q.Encode()
}

func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// provider walks the browser from the start step through the fake provider to
// the callback, and returns the answer of the callback and the callback that the
// browser was sent.
type walk struct {
	start    reply
	callback reply
	cb       idptest.Callback
}

// throughProvider takes the answer of the start step to the fake provider and the
// callback back, as the browser does. The cookie of the start comes with a GET
// callback and not with a POST that the provider made.
func (b *browser) throughProvider(start reply) walk {
	b.f.t.Helper()
	if start.StatusCode != http.StatusSeeOther {
		b.f.t.Fatalf("start: %d\n%s", start.StatusCode, start.body)
	}
	to := start.Header.Get("Location")
	authorize := b.f.fake.Authorize
	if strings.HasPrefix(to, b.f.oidc.Issuer()+"/") {
		authorize = b.f.oidc.Authorize
	}
	cb, err := authorize(to)
	if err != nil {
		b.f.t.Fatal(err)
	}
	var res reply
	if cb.Method == http.MethodPost {
		res = b.do(http.MethodPost, cb.URL, visit{form: cb.Values, crossSite: true})
	} else {
		res = b.do(http.MethodGet, cb.URL+"?"+cb.Values.Encode(), visit{})
	}
	return walk{start: start, callback: res, cb: cb}
}

// signIn runs the whole flow of an application that sends idp_hint and returns
// the last answer: the redirect to the application, or what stopped the flow.
func (b *browser) signIn(provider string, extra ...string) (walk, reply) {
	b.f.t.Helper()
	auth := b.get(authorizeURL(append([]string{"idp_hint", provider}, extra...)...))
	if auth.StatusCode != http.StatusFound {
		b.f.t.Fatalf("authorize: %d\n%s", auth.StatusCode, auth.body)
	}
	w := b.throughProvider(b.get(auth.Header.Get("Location")))
	if strings.HasPrefix(w.callback.Header.Get("Location"), appBack) || w.callback.StatusCode != http.StatusSeeOther {
		return w, w.callback
	}
	return w, b.get(w.callback.Header.Get("Location"))
}

type tokens struct {
	status int
	body   map[string]any
}

// redeem exchanges the code of a sign-in.
func (f *fixture) redeem(t *testing.T, code string) tokens {
	t.Helper()
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {appBack}, "code_verifier": {appVerify}}
	return f.tokenCall(t, form)
}

func (f *fixture) tokenCall(t *testing.T, form url.Values) tokens {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.url+"/t/acme/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("web", f.secret)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out := tokens{status: res.StatusCode}
	b, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(b, &out.body)
	return out
}

func claimsOf(t *testing.T, jws string) map[string]any {
	t.Helper()
	parsed, err := jwt.ParseSigned(jws, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]any
	if err := parsed.UnsafeClaimsWithoutVerification(&all); err != nil {
		t.Fatal(err)
	}
	return all
}

func strs(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, s := range list {
		out = append(out, s.(string))
	}
	return out
}

func (f *fixture) audit(t *testing.T, tenant, action string) []audit.Stored {
	t.Helper()
	events, err := audit.List(context.Background(), f.pool, tenant, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Stored
	for _, e := range events {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

func (f *fixture) ssoCount() int {
	var n int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM sso_sessions`).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *fixture) ssoRow() (amr []string, idpName *string) {
	if err := f.pool.QueryRow(context.Background(), `SELECT amr, idp FROM sso_sessions ORDER BY created_at DESC LIMIT 1`).Scan(&amr, &idpName); err != nil {
		f.t.Fatal(err)
	}
	return amr, idpName
}

func (f *fixture) userByEmail(tenant, email string) (directory.User, bool) {
	var id string
	err := f.pool.QueryRow(context.Background(), `SELECT id::text FROM users WHERE tenant_id = $1 AND email = $2`, tenant, email).Scan(&id)
	if err != nil {
		return directory.User{}, false
	}
	var uid pgtype.UUID
	_ = uid.Scan(id)
	u, err := directory.GetUser(context.Background(), f.pool, tenant, uid)
	if err != nil {
		f.t.Fatal(err)
	}
	return u, true
}
