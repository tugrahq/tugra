package oauth_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/enrolcode/enrolcodetest"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/oauth"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/pat"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/suspicious"
	"github.com/tugrahq/tugra/internal/token"
	"github.com/tugrahq/tugra/internal/totp"
	"github.com/tugrahq/tugra/internal/totp/totptest"
)

const (
	password  = "correct horse battery"
	callback  = "https://app.example.com/callback"
	signedOut = "https://app.example.com/signed-out"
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

// authFixture serves the authorization endpoint and the sign-in page of tenants
// acme and globex.
type authFixture struct {
	url    string
	pool   *pgxpool.Pool
	sso    *sso.Service
	codes  *oauth.Codes
	keys   *keys.Store
	logs   *syncBuffer
	ada    directory.User
	bob    directory.User
	issuer string
	// secrets are the client secrets by tenant and client id.
	secrets  map[string]string
	sessions *session.Service
	// factors, second and account are the second factor of the sign-in.
	factors *totp.Store
	second  *login.SecondFactor
	account *login.Account
	kit     *enrolcodetest.Kit
	// keysDown makes the public keys unreadable.
	keysDown atomic.Bool
	watch    *suspicious.Detector
}

func newAuthFixture(t *testing.T, mods ...func(*server.Options)) *authFixture {
	t.Helper()
	ctx := context.Background()
	logs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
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
	must(directory.CreateTenant(ctx, pool, "acme", "Acme"))
	must(directory.CreateTenant(ctx, pool, "globex", "Globex"))
	f := &authFixture{pool: pool, logs: logs, issuer: publicURL + "/t/acme", secrets: map[string]string{}}
	user := func(tenant string, p directory.Profile) directory.User {
		u, err := directory.CreateUser(ctx, pool, tenant, directory.NewUser{Profile: p, Password: password})
		must(err)
		return u
	}
	f.ada = user("acme", directory.Profile{Email: "ada@acme.com", Username: "ada", Name: "Ada"})
	f.bob = user("acme", directory.Profile{Email: "bob@acme.com"})
	user("globex", directory.Profile{Email: "ada@acme.com"})

	code := []string{directory.GrantAuthorizationCode, directory.GrantRefreshToken}
	scopes := []string{"openid", "profile", "email", "offline_access"}
	for _, c := range []directory.Client{
		{ID: "web", Grants: code, RedirectURIs: []string{callback, callback + "?tab=1"}, PostLogoutRedirectURIs: []string{signedOut, signedOut + "?from=idp"}, Scopes: scopes},
		{ID: "spa", Public: true, Grants: code, RedirectURIs: []string{"https://spa.example.com/cb"}, Scopes: []string{"openid", "profile"}},
		{ID: "cli", Public: true, Grants: code, RedirectURIs: []string{"http://127.0.0.1/cb"}, Scopes: []string{"openid"}},
		{ID: "web2", Grants: code, RedirectURIs: []string{callback}, PostLogoutRedirectURIs: []string{"https://app.example.com/bye"}, Scopes: scopes},
		{ID: "bare", Grants: code, RedirectURIs: []string{callback}},
		{ID: "off", Grants: code, RedirectURIs: []string{callback}, Scopes: []string{"openid"}, Disabled: true},
		{ID: "app", Public: true, Grants: code, RedirectURIs: []string{"https://app2.example.com/cb"}, Scopes: []string{"openid", "profile", "offline_access"}},
		{ID: "worker", Grants: []string{directory.GrantClientCredentials}},
		{ID: "api", Audience: "https://api.example.com", Grants: code, RedirectURIs: []string{"https://api.example.com/cb"}, Scopes: scopes},
		{ID: "custom", Grants: code, RedirectURIs: []string{callback}, Scopes: []string{"openid"}, LoginURL: "https://login.example.com/start", LoginClient: "web"},
	} {
		must(directory.CreateClient(ctx, pool, "acme", c))
		if !c.Public {
			secret := directory.NewSecret()
			_, err := directory.AddClientSecret(ctx, pool, "acme", c.ID, secret)
			must(err)
			f.secrets["acme/"+c.ID] = secret
		}
	}
	// globex has a client of the same id with another redirect URI.
	must(directory.CreateClient(ctx, pool, "globex", directory.Client{ID: "web", Grants: code, RedirectURIs: []string{"https://globex.example.com/cb"}, Scopes: scopes}))
	f.secrets["globex/web"] = directory.NewSecret()
	_, err = directory.AddClientSecret(ctx, pool, "globex", "web", f.secrets["globex/web"])
	must(err)

	box, err := encrypt.New(make([]byte, 32))
	must(err)
	f.sso, err = sso.NewService(pool, publicURL)
	must(err)
	f.codes = oauth.NewCodes(pool)
	f.keys = keys.NewStore(pool, box)
	limiter := ratelimit.New(pool, box.Derive("ratelimit"))
	resolver := clientip.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	logins := login.NewStore(pool)
	recorder := audit.NewRecorder(pool, logger)
	f.factors = totp.NewStore(pool, box, limiter, logger).WithClock(totptest.Now)
	f.kit = enrolcodetest.New(t, pool, box, limiter, logger)
	f.second = login.NewSecondFactor(login.SecondOptions{
		Pool: pool, Factors: f.factors, Steps: onetime.New(pool), Enrol: f.kit.Service, SSO: f.sso, Audit: recorder,
		PublicURL: publicURL, CSRFKeys: box.DeriveAll("login-csrf"), Logger: logger,
	})
	f.account = login.NewAccount(login.AccountOptions{
		Pool: pool, Factors: f.factors, Authenticator: signin.NewAuthenticator(pool, limiter, logger), SSO: f.sso, Audit: recorder, ClientIP: resolver,
		PublicURL: publicURL, CSRFKeys: box.DeriveAll("account-csrf"), Logger: logger,
	})
	f.watch = suspicious.New(suspicious.Options{Pool: pool, Audit: recorder, Logger: logger})
	f.sso.WatchSignIns(f.watch)
	authorize := oauth.NewAuthorizeEndpoint(oauth.AuthorizeOptions{
		Watch: f.watch, Pool: pool, SSO: f.sso, Logins: logins, Codes: f.codes, Audit: recorder, Limiter: limiter, ClientIP: resolver, Logger: logger, Challenges: onetime.New(pool), Second: f.second, PublicURL: publicURL, CSRFKeys: box.DeriveAll("consent-csrf"),
		Keys: func(ctx context.Context, tenant string) (jose.JSONWebKeySet, error) {
			if f.keysDown.Load() {
				return jose.JSONWebKeySet{}, errors.New("keys are down")
			}
			return f.keys.Public(ctx, tenant)
		},
	})
	pages := login.NewPages(login.Options{
		Pool: pool, Second: f.second, Store: logins, Authenticator: signin.NewAuthenticator(pool, limiter, logger), SSO: f.sso, Audit: recorder,
		ClientIP: resolver, PublicURL: publicURL, CSRFKeys: box.DeriveAll("login-csrf"), Logger: logger, Continue: authorize.Continue,
	})
	issuer := token.NewIssuer(f.keys)
	f.sessions = session.NewService(pool, box, issuer)
	tokens := oauth.NewTokenEndpoint(oauth.TokenOptions{
		Pool: pool, Issuer: issuer, Sessions: f.sessions, Codes: f.codes, Limiter: limiter, ClientIP: resolver, Audit: recorder, Logger: logger,
	})
	userinfo := oauth.NewUserInfoEndpoint(oauth.UserInfoOptions{Pool: pool, Logger: logger, Tokens: pat.NewService(pat.Options{Pool: pool, Limiter: limiter, Audit: recorder, ClientIP: resolver, Logger: logger}), Keys: func(ctx context.Context, tenant string) (jose.JSONWebKeySet, error) {
		if f.keysDown.Load() {
			return jose.JSONWebKeySet{}, errors.New("keys are down")
		}
		return f.keys.Public(ctx, tenant)
	}})
	logout := oauth.NewLogoutEndpoint(oauth.LogoutOptions{
		Pool: pool, SSO: f.sso, Sessions: f.sessions, Audit: recorder, PublicURL: publicURL, CSRFKeys: box.DeriveAll("logout-csrf"), Logger: logger,
		Keys: func(ctx context.Context, tenant string) (jose.JSONWebKeySet, error) {
			if f.keysDown.Load() {
				return jose.JSONWebKeySet{}, errors.New("keys are down")
			}
			return f.keys.Public(ctx, tenant)
		},
	})
	opts := server.Options{
		Logout: logout.Serve,
		Ready:  pool.Ping, PublicURL: publicURL, PublicKeys: f.keys.Public, Authorize: authorize.Serve, Consent: authorize.Consent, ConsentSubmit: authorize.ConsentSubmit, AdvertiseCodeFlow: true,
		UserInfo: userinfo.Serve, UserInfoPreflight: userinfo.Preflight,
		AllowOrigin: func(ctx context.Context, tenant, origin string) (bool, error) {
			return oauth.OriginAllowedFor(ctx, pool, tenant, origin)
		},
		LoginChallenge: authorize.LoginChallenge, AcceptLogin: authorize.AcceptLogin, RejectLogin: authorize.RejectLogin, CompleteLogin: authorize.CompleteLogin,
		LoginPage: pages.Show, LoginSubmit: pages.Submit, Token: tokens.Serve,
		LoginMFAPage: f.second.Show, LoginMFASubmit: f.second.Submit, AccountMFAPage: f.account.Show, AccountMFASubmit: f.account.Submit, TokenPreflight: tokens.Preflight, Revoke: tokens.Revoke,
		HasPublicClients: func(ctx context.Context, tenant string) (bool, error) {
			return directory.HasPublicCodeClients(ctx, pool, tenant)
		},
	}
	opts.Branding = func(ctx context.Context, tenant string) (page.Brand, error) {
		b, err := directory.GetBranding(ctx, pool, tenant)
		return page.Brand{Title: b.PageTitle, Logo: b.Logo}, err
	}
	for _, m := range mods {
		m(&opts)
	}
	srv := httptest.NewServer(suspicious.Middleware(resolver, server.Handler(opts, logger)))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

type reply struct {
	*http.Response
	body string
}

// location parses the redirect of a response, or fails the test if there is none.
func (r reply) location(t *testing.T) *url.URL {
	t.Helper()
	loc := r.Header.Get("Location")
	if loc == "" {
		t.Fatalf("no redirect: status %d\n%s", r.StatusCode, r.body)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func send(t *testing.T, req *http.Request) reply {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return reply{res, string(b)}
}

// valid is a request that is accepted. Tests change one parameter at a time.
func valid(extra ...string) url.Values {
	v := url.Values{
		"client_id": {"web"}, "redirect_uri": {callback}, "response_type": {"code"}, "scope": {"openid profile"},
		"state": {"xyz"}, "nonce": {"n-0S6_WzA2Mj"},
	}
	for i := 0; i < len(extra); i += 2 {
		if extra[i+1] == "-" {
			v.Del(extra[i])
		} else {
			v.Set(extra[i], extra[i+1])
		}
	}
	return v
}

func (f *authFixture) get(t *testing.T, tenant string, q url.Values, mods ...func(*http.Request)) reply {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.url+"/t/"+tenant+"/authorize?"+q.Encode(), nil)
	for _, m := range mods {
		m(req)
	}
	return send(t, req)
}

func (f *authFixture) post(t *testing.T, tenant string, form url.Values) reply {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.url+"/t/"+tenant+"/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return send(t, req)
}

// session signs the user in as the sign-in page does and returns the cookie.
func (f *authFixture) session(t *testing.T, tenant string, u directory.User) (*http.Cookie, sso.Session) {
	t.Helper()
	w := httptest.NewRecorder()
	s, err := f.sso.Establish(context.Background(), w, tenant, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("%d cookies", len(cookies))
	}
	return cookies[0], s
}

func withCookie(c *http.Cookie) func(*http.Request) {
	return func(r *http.Request) { r.AddCookie(c) }
}

// answer checks that a response redirects to the application with the error and
// state, and returns the redirect.
func wantError(t *testing.T, res reply, code string) url.Values {
	t.Helper()
	return wantErrorAt(t, res, callback, code)
}

func wantErrorAt(t *testing.T, res reply, base, code string) url.Values {
	t.Helper()
	if res.StatusCode != http.StatusFound && res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d, want a redirect with %s\n%s", res.StatusCode, code, res.body)
	}
	loc := res.location(t)
	q := loc.Query()
	if !strings.HasPrefix(loc.String(), base) || q.Get("error") != code || q.Get("error_description") == "" || q.Get("code") != "" {
		t.Fatalf("redirect %s, want error %s", loc, code)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", res.Header.Get("Cache-Control"))
	}
	return q
}

func wantPage(t *testing.T, res reply) {
	t.Helper()
	if res.StatusCode < 400 || res.Header.Get("Location") != "" || !strings.Contains(res.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("want a page without a redirect, got %d %q\n%s", res.StatusCode, res.Header.Get("Location"), res.body)
	}
	if res.Header.Get("X-Frame-Options") != "DENY" || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers %v", res.Header)
	}
}

func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

var pkce = challengeOf("a-verifier-of-at-least-43-characters-0123456789")

func TestRequestValidation(t *testing.T) {
	f := newAuthFixture(t)
	cookie, _ := f.session(t, "acme", f.ada)
	long := strings.Repeat("a", 600)
	tests := []struct {
		name string
		req  url.Values
		code string // the error that goes back; "page" means no redirect
	}{
		{"valid", valid(), ""},
		{"no client_id", valid("client_id", "-"), "page"},
		{"empty client_id", valid("client_id", ""), "page"},
		{"unknown client", valid("client_id", "nobody"), "page"},
		{"control character in client_id", valid("client_id", "web\x00"), "page"},
		{"disabled client", valid("client_id", "off"), "page"},
		{"client without the code grant", valid("client_id", "worker"), "page"},
		{"repeated client_id", func() url.Values { v := valid(); v.Add("client_id", "web"); return v }(), "page"},
		{"no redirect_uri", valid("redirect_uri", "-"), "page"},
		{"empty redirect_uri", valid("redirect_uri", ""), "page"},
		{"other redirect_uri", valid("redirect_uri", "https://evil.example.com/callback"), "page"},
		{"redirect_uri with a longer path", valid("redirect_uri", callback+"/x"), "page"},
		{"redirect_uri with another query", valid("redirect_uri", callback+"?tab=2"), "page"},
		{"redirect_uri with a fragment", valid("redirect_uri", callback+"#x"), "page"},
		{"redirect_uri in other case", valid("redirect_uri", "https://APP.example.com/callback"), "page"},
		{"repeated redirect_uri", func() url.Values { v := valid(); v.Add("redirect_uri", callback); return v }(), "page"},
		{"registered redirect_uri with a query", valid("redirect_uri", callback+"?tab=1"), ""},
		{"no response_type", valid("response_type", "-"), "invalid_request"},
		{"token response_type", valid("response_type", "token"), "unsupported_response_type"},
		{"id_token response_type", valid("response_type", "id_token"), "unsupported_response_type"},
		{"hybrid response_type", valid("response_type", "code id_token"), "unsupported_response_type"},
		{"repeated response_type", func() url.Values { v := valid(); v.Add("response_type", "code"); return v }(), "invalid_request"},
		{"fragment response_mode", valid("response_mode", "fragment"), "invalid_request"},
		{"form_post response_mode", valid("response_mode", "form_post"), "invalid_request"},
		{"query response_mode", valid("response_mode", "query"), ""},
		{"no scope", valid("scope", "-"), "invalid_scope"},
		{"scope without openid", valid("scope", "profile"), "invalid_scope"},
		{"unknown scope", valid("scope", "openid admin"), "invalid_scope"},
		{"scope the client may not ask", valid("client_id", "spa", "redirect_uri", "https://spa.example.com/cb", "scope", "openid email", "code_challenge", pkce, "code_challenge_method", "S256"), "invalid_scope"},
		{"scope with a double space", valid("scope", "openid  profile"), "invalid_scope"},
		{"repeated scope value", valid("scope", "openid openid profile"), ""},
		{"too long scope", valid("scope", "openid "+long), "invalid_scope"},
		{"client without scopes", valid("client_id", "bare"), "invalid_scope"},
		{"repeated scope", func() url.Values { v := valid(); v.Add("scope", "openid"); return v }(), "invalid_request"},
		{"no state", valid("state", "-"), ""},
		{"too long state", valid("state", long), "invalid_request"},
		{"state with a control character", valid("state", "a\nb"), "invalid_request"},
		{"too long nonce", valid("nonce", long), "invalid_request"},
		{"nonce with a control character", valid("nonce", "a\x01"), "invalid_request"},
		{"no nonce", valid("nonce", "-"), ""},
		{"S256 challenge", valid("code_challenge", pkce, "code_challenge_method", "S256"), ""},
		{"plain challenge", valid("code_challenge", pkce, "code_challenge_method", "plain"), "invalid_request"},
		{"challenge without a method", valid("code_challenge", pkce), "invalid_request"},
		{"method without a challenge", valid("code_challenge_method", "S256"), "invalid_request"},
		{"short challenge", valid("code_challenge", "abc", "code_challenge_method", "S256"), "invalid_request"},
		{"challenge with padding", valid("code_challenge", pkce[:42]+"=", "code_challenge_method", "S256"), "invalid_request"},
		{"challenge with a dot", valid("code_challenge", pkce[:42]+".", "code_challenge_method", "S256"), "invalid_request"},
		{"public client without a challenge", valid("client_id", "spa", "redirect_uri", "https://spa.example.com/cb"), "invalid_request"},
		{"public client with a challenge", valid("client_id", "spa", "redirect_uri", "https://spa.example.com/cb", "code_challenge", pkce, "code_challenge_method", "S256"), ""},
		{"loopback redirect_uri with another port", valid("client_id", "cli", "redirect_uri", "http://127.0.0.1:5123/cb", "scope", "openid", "code_challenge", pkce, "code_challenge_method", "S256"), ""},
		{"prompt none with a session", valid("prompt", "none"), ""},
		{"unknown prompt", valid("prompt", "dance"), "invalid_request"},
		{"empty prompt value", valid("prompt", "login  none"), "invalid_request"},
		{"prompt none with login", valid("prompt", "none login"), "invalid_request"},
		{"prompt none with consent", valid("prompt", "none consent"), "invalid_request"},
		// A client without require_consent asks for nothing.
		{"prompt consent", valid("prompt", "consent"), ""},
		{"prompt select_account", valid("prompt", "select_account"), "interaction_required"},
		{"prompt consent and select_account", valid("prompt", "consent select_account"), "interaction_required"},
		{"max_age", valid("max_age", "3600"), ""},
		{"max_age beyond a duration", valid("max_age", "9999999999"), ""},
		{"negative max_age", valid("max_age", "-1"), "invalid_request"},
		{"max_age with a letter", valid("max_age", "12a"), "invalid_request"},
		{"max_age with a plus", valid("max_age", "+1"), "invalid_request"},
		{"huge max_age", valid("max_age", "99999999999"), "invalid_request"},
		{"too long login_hint", valid("login_hint", strings.Repeat("a", 321)), "invalid_request"},
		{"login_hint with a control character", valid("login_hint", "a\x00"), "invalid_request"},
		{"id_token_hint that is not a token", valid("id_token_hint", "garbage"), "invalid_request"},
		{"id_token_hint with odd characters", valid("id_token_hint", "a b"), "invalid_request"},
		{"request object", valid("request", "eyJhbGciOiJub25lIn0."), "request_not_supported"},
		{"request_uri", valid("request_uri", "https://evil.example.com/r"), "request_uri_not_supported"},
		{"registration", valid("registration", "{}"), "registration_not_supported"},
		{"claims is ignored", valid("claims", `{"id_token":{"email":null}}`), ""},
		{"empty claims is ignored", valid("claims", ""), ""},
		{"acr_values is ignored", valid("acr_values", "1"), ""},
		{"unknown parameters are ignored", valid("ui_locales", "tr", "display", "page", "foo", "bar"), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := f.get(t, "acme", tc.req, withCookie(cookie))
			switch tc.code {
			case "page":
				wantPage(t, res)
			case "":
				loc := res.location(t)
				q := loc.Query()
				if res.StatusCode != http.StatusFound || q.Get("code") == "" || q.Get("error") != "" {
					t.Fatalf("status %d, redirect %s\n%s", res.StatusCode, loc, res.body)
				}
				if got, want := q.Get("state"), tc.req.Get("state"); got != want {
					t.Errorf("state %q, want %q", got, want)
				}
			default:
				base := tc.req.Get("redirect_uri")
				q := wantErrorAt(t, res, base, tc.code)
				// The state goes back with the error when it is fine, and not otherwise.
				want := tc.req.Get("state")
				if tc.name == "too long state" || tc.name == "state with a control character" {
					want = ""
				}
				if got := q.Get("state"); got != want {
					t.Errorf("state %q, want %q", got, want)
				}
			}
		})
	}
}

func TestPostRequest(t *testing.T) {
	f := newAuthFixture(t)
	cookie, _ := f.session(t, "acme", f.ada)
	res := f.post(t, "acme", valid())
	if res.StatusCode != http.StatusSeeOther || res.location(t).Query().Get("error") != "" {
		t.Fatalf("no session: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if !strings.HasPrefix(res.location(t).String(), f.issuer+"/login?request=") {
		t.Errorf("redirect %s", res.location(t))
	}
	req, _ := http.NewRequest(http.MethodPost, f.url+"/t/acme/authorize", strings.NewReader(valid().Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	res = send(t, req)
	if res.StatusCode != http.StatusSeeOther || res.location(t).Query().Get("code") == "" {
		t.Fatalf("with a session: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	// The query string of a POST is not read.
	req, _ = http.NewRequest(http.MethodPost, f.url+"/t/acme/authorize?"+valid().Encode(), strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wantPage(t, send(t, req))
	// Neither is a body of another type.
	req, _ = http.NewRequest(http.MethodPost, f.url+"/t/acme/authorize", strings.NewReader(`{"client_id":"web"}`))
	req.Header.Set("Content-Type", "application/json")
	wantPage(t, send(t, req))
	req, _ = http.NewRequest(http.MethodPost, f.url+"/t/acme/authorize", strings.NewReader("a="+strings.Repeat("x", 20<<10)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if res := send(t, req); res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("large body: status %d", res.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, f.url+"/t/acme/authorize", strings.NewReader("a=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wantPage(t, send(t, req))
	// Other methods are not routed.
	req, _ = http.NewRequest(http.MethodPut, f.url+"/t/acme/authorize?"+valid().Encode(), nil)
	if res := send(t, req); res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("PUT: status %d", res.StatusCode)
	}
}

func TestTenantIsolation(t *testing.T) {
	f := newAuthFixture(t)
	cookie, _ := f.session(t, "acme", f.ada)
	// globex has a client "web" of its own, with its own redirect URI.
	wantPage(t, f.get(t, "globex", valid(), withCookie(cookie)))
	res := f.get(t, "globex", valid("redirect_uri", "https://globex.example.com/cb"), withCookie(cookie))
	if loc := res.location(t); !strings.HasPrefix(loc.String(), publicURL+"/t/globex/login?request=") {
		t.Errorf("the session of acme was used in globex: %s", loc)
	}
	// A client that only acme has is unknown in globex.
	wantPage(t, f.get(t, "globex", valid("client_id", "spa", "redirect_uri", "https://spa.example.com/cb"), withCookie(cookie)))
	// A tenant that does not exist has no clients.
	wantPage(t, f.get(t, "nobody", valid()))
	// The system realm has no authorization endpoint.
	req, _ := http.NewRequest(http.MethodGet, f.url+"/system/authorize?"+valid().Encode(), nil)
	if res := send(t, req); res.StatusCode != http.StatusNotFound {
		t.Errorf("system realm: status %d", res.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, f.url+"/system/authorize", strings.NewReader(valid().Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if res := send(t, req); res.StatusCode != http.StatusNotFound && res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("system realm POST: status %d", res.StatusCode)
	}
}

func codeOf(t *testing.T, res reply) string {
	t.Helper()
	code := res.location(t).Query().Get("code")
	if code == "" {
		t.Fatalf("no code in %s", res.Header.Get("Location"))
	}
	return code
}

func TestCodeIsBoundToTheRequest(t *testing.T) {
	f := newAuthFixture(t)
	cookie, session := f.session(t, "acme", f.ada)
	res := f.get(t, "acme", valid("scope", "openid email", "code_challenge", pkce, "code_challenge_method", "S256", "redirect_uri", callback+"?tab=1"), withCookie(cookie))
	if res.StatusCode != http.StatusFound || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d headers %v", res.StatusCode, res.Header)
	}
	loc := res.location(t)
	if !strings.HasPrefix(loc.String(), callback+"?tab=1&code=") || loc.Query().Get("tab") != "1" || loc.Query().Get("state") != "xyz" {
		t.Errorf("redirect %s", loc)
	}
	got, err := f.codes.Redeem(context.Background(), "acme", loc.Query().Get("code"))
	if err != nil {
		t.Fatal(err)
	}
	if got.ClientID != "web" || got.UserID != f.ada.ID || got.RedirectURI != callback+"?tab=1" || !slices.Equal(got.Scopes, []string{"openid", "email"}) ||
		got.Nonce != "n-0S6_WzA2Mj" || got.CodeChallenge != pkce || got.SSOSessionID != session.ID || !got.AuthTime.Equal(session.AuthTime) {
		t.Errorf("code %+v", got)
	}
	events, err := audit.List(context.Background(), f.pool, "acme", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	var issued int
	for _, e := range events {
		if e.Action == "authorization.code_issue" && e.Outcome == audit.Success {
			issued++
			if e.Actor.ID != directory.UUIDString(f.ada.ID) || e.Actor.Type != audit.User || e.Target.ID != "web" {
				t.Errorf("event %+v", e)
			}
		}
	}
	if issued != 1 {
		t.Errorf("%d code_issue events", issued)
	}
	// Neither the code nor the challenge nor the nonce is in the audit log or the log.
	raw, _ := json.Marshal(events)
	for _, secret := range []string{loc.Query().Get("code"), pkce, "n-0S6_WzA2Mj"} {
		if strings.Contains(string(raw), secret) || strings.Contains(f.logs.String(), secret) {
			t.Errorf("%q is in the audit events or the log", secret)
		}
	}
}

func TestSessionsAndPrompts(t *testing.T) {
	f := newAuthFixture(t)
	ctx := context.Background()
	cookie, session := f.session(t, "acme", f.ada)
	toLogin := func(t *testing.T, res reply) {
		t.Helper()
		if res.StatusCode != http.StatusFound || !strings.HasPrefix(res.location(t).String(), f.issuer+"/login?request=") {
			t.Fatalf("status %d, redirect %s", res.StatusCode, res.Header.Get("Location"))
		}
	}
	age := func(d time.Duration) {
		t.Helper()
		if _, err := f.pool.Exec(ctx, `UPDATE sso_sessions SET auth_time = now() - $2::float8 * interval '1 second' WHERE id = $1`, session.ID, d.Seconds()); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("no session goes to the sign-in page", func(t *testing.T) {
		res := f.get(t, "acme", valid("login_hint", "ada@acme.com"))
		toLogin(t, res)
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("headers %v", res.Header)
		}
		// The request waits in the store, with the validated parameters and the hint.
		id := res.location(t).Query().Get("request")
		req, err := login.NewStore(f.pool).Get(ctx, "acme", id)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := url.ParseQuery(string(req.Data))
		if req.ClientID != "web" || req.LoginHint != "ada@acme.com" || data.Get("redirect_uri") != callback || data.Get("state") != "xyz" || data.Get("scope") != "openid profile" || data.Has("login_hint") {
			t.Errorf("stored %+v %v", req, data)
		}
	})
	t.Run("a session of a cookie that is not ours is none", func(t *testing.T) {
		toLogin(t, f.get(t, "acme", valid(), withCookie(&http.Cookie{Name: cookie.Name, Value: "x"})))
		other := *cookie
		other.Value = strings.Repeat("A", 43)
		toLogin(t, f.get(t, "acme", valid(), withCookie(&other)))
	})
	t.Run("prompt=none without a session", func(t *testing.T) {
		wantError(t, f.get(t, "acme", valid("prompt", "none")), "login_required")
	})
	t.Run("prompt=none with a session", func(t *testing.T) {
		res := f.get(t, "acme", valid("prompt", "none"), withCookie(cookie))
		_ = codeOf(t, res)
	})
	t.Run("prompt=login forces a sign-in", func(t *testing.T) {
		toLogin(t, f.get(t, "acme", valid("prompt", "login"), withCookie(cookie)))
	})
	t.Run("max_age=0 forces a sign-in", func(t *testing.T) {
		toLogin(t, f.get(t, "acme", valid("max_age", "0"), withCookie(cookie)))
	})
	t.Run("max_age", func(t *testing.T) {
		age(10 * time.Minute)
		defer age(0)
		_ = codeOf(t, f.get(t, "acme", valid("max_age", "700"), withCookie(cookie)))
		toLogin(t, f.get(t, "acme", valid("max_age", "300"), withCookie(cookie)))
		wantError(t, f.get(t, "acme", valid("max_age", "300", "prompt", "none"), withCookie(cookie)), "login_required")
		_ = codeOf(t, f.get(t, "acme", valid(), withCookie(cookie)))
	})
	t.Run("the code carries the time of the sign-in", func(t *testing.T) {
		age(10 * time.Minute)
		defer age(0)
		got, err := f.codes.Redeem(ctx, "acme", codeOf(t, f.get(t, "acme", valid(), withCookie(cookie))))
		if err != nil {
			t.Fatal(err)
		}
		if d := time.Since(got.AuthTime); d < 9*time.Minute || d > 11*time.Minute {
			t.Errorf("auth_time is %s ago", d)
		}
	})
	t.Run("an ended session is none", func(t *testing.T) {
		c, s := f.session(t, "acme", f.bob)
		if err := f.sso.End(ctx, "acme", s.ID); err != nil {
			t.Fatal(err)
		}
		toLogin(t, f.get(t, "acme", valid(), withCookie(c)))
		wantError(t, f.get(t, "acme", valid("prompt", "none"), withCookie(c)), "login_required")
	})
	t.Run("a suspended user has no session", func(t *testing.T) {
		c, _ := f.session(t, "acme", f.bob)
		if _, err := f.pool.Exec(ctx, `UPDATE users SET state = 'suspended' WHERE id = $1`, f.bob.ID); err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = f.pool.Exec(ctx, `UPDATE users SET state = 'active' WHERE id = $1`, f.bob.ID) }()
		wantError(t, f.get(t, "acme", valid("prompt", "none"), withCookie(c)), "login_required")
	})
	t.Run("a client with a login_url", func(t *testing.T) {
		_ = f.start(t, custom())
		wantError(t, f.get(t, "acme", custom("prompt", "none")), "login_required")
		// With a session there is nothing to sign in for.
		_ = codeOf(t, f.get(t, "acme", valid("client_id", "custom", "scope", "openid"), withCookie(cookie)))
	})
	t.Run("a session that is used stays alive", func(t *testing.T) {
		if _, err := f.pool.Exec(ctx, `UPDATE sso_sessions SET last_used_at = now() - interval '1 hour' WHERE id = $1`, session.ID); err != nil {
			t.Fatal(err)
		}
		_ = codeOf(t, f.get(t, "acme", valid(), withCookie(cookie)))
		var used time.Time
		if err := f.pool.QueryRow(ctx, `SELECT last_used_at FROM sso_sessions WHERE id = $1`, session.ID).Scan(&used); err != nil {
			t.Fatal(err)
		}
		if time.Since(used) > time.Minute {
			t.Errorf("last used %s ago", time.Since(used))
		}
	})
}

// idToken signs a token the way the ID token of #82 will be: for a client,
// by the keys of the issuer.
func (f *authFixture) idToken(t *testing.T, tenant, sub, audience string, mod ...func(map[string]any)) string {
	t.Helper()
	claims := map[string]any{"iss": publicURL + "/t/" + tenant, "sub": sub, "aud": audience, "iat": time.Now().Add(-48 * time.Hour).Unix(), "exp": time.Now().Add(-47 * time.Hour).Unix()}
	for _, m := range mod {
		m(claims)
	}
	payload, _ := json.Marshal(claims)
	key, err := f.keys.Signing(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key.Private, KeyID: key.ID}}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestIDTokenHint(t *testing.T) {
	f := newAuthFixture(t)
	cookie, _ := f.session(t, "acme", f.ada)
	ada, bob := directory.UUIDString(f.ada.ID), directory.UUIDString(f.bob.ID)

	// An expired token of the user who is signed in is fine.
	_ = codeOf(t, f.get(t, "acme", valid("id_token_hint", f.idToken(t, "acme", ada, "web")), withCookie(cookie)))
	// It names another user: the session is of no use, with prompt=none too.
	res := f.get(t, "acme", valid("id_token_hint", f.idToken(t, "acme", bob, "web")), withCookie(cookie))
	if !strings.HasPrefix(res.location(t).String(), f.issuer+"/login?request=") {
		t.Errorf("redirect %s", res.location(t))
	}
	wantError(t, f.get(t, "acme", valid("prompt", "none", "id_token_hint", f.idToken(t, "acme", bob, "web")), withCookie(cookie)), "login_required")

	invalid := map[string]string{
		"another audience":   f.idToken(t, "acme", ada, "spa"),
		"another issuer":     f.idToken(t, "acme", ada, "web", func(c map[string]any) { c["iss"] = "https://evil.example.com" }),
		"no subject":         f.idToken(t, "acme", "", "web"),
		"another tenant":     f.idToken(t, "globex", ada, "web", func(c map[string]any) { c["iss"] = publicURL + "/t/acme" }),
		"not a jwt":          "a.b.c",
		"signed with no key": unsigned(ada),
	}
	for name, hint := range invalid {
		t.Run(name, func(t *testing.T) {
			wantError(t, f.get(t, "acme", valid("id_token_hint", hint), withCookie(cookie)), "invalid_request")
		})
	}
	// An access token is not an ID token.
	access, err := token.NewIssuer(f.keys).Access(context.Background(), "acme", f.issuer, token.Access{Subject: ada, Audience: "web", ClientID: "web"})
	if err != nil {
		t.Fatal(err)
	}
	wantError(t, f.get(t, "acme", valid("id_token_hint", access), withCookie(cookie)), "invalid_request")
}

// unsigned is a token with the algorithm "none".
func unsigned(sub string) string {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	return enc(`{"alg":"none"}`) + "." + enc(`{"iss":"`+publicURL+`/t/acme","sub":"`+sub+`","aud":"web"}`) + "."
}

func TestUnavailableDatabaseAndKeys(t *testing.T) {
	f := newAuthFixture(t)
	cookie, _ := f.session(t, "acme", f.ada)
	hint := f.idToken(t, "acme", directory.UUIDString(f.ada.ID), "web")
	// With the keys down a hint cannot be checked. That is our error, and it
	// goes back to the application, which is trusted by then.
	f.keysDown.Store(true)
	wantError(t, f.get(t, "acme", valid("id_token_hint", hint), withCookie(cookie)), "server_error")
	f.keysDown.Store(false)
	_ = codeOf(t, f.get(t, "acme", valid("id_token_hint", hint), withCookie(cookie)))
	if !strings.Contains(f.logs.String(), "cannot verify the id_token_hint") || strings.Contains(f.logs.String(), hint) {
		t.Errorf("log %s", f.logs.String())
	}
	// Without the database nothing is known: a page, and no redirect.
	f.pool.Close()
	res := f.get(t, "acme", valid(), withCookie(cookie))
	if res.StatusCode != http.StatusInternalServerError || res.Header.Get("Location") != "" || strings.Contains(res.body, "closed") {
		t.Errorf("status %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

var hidden = regexp.MustCompile(`<input type="hidden" name="(\w+)" value="([^"]*)">`)

func TestFullFlowThroughTheSignInPage(t *testing.T) {
	f := newAuthFixture(t)
	ctx := context.Background()
	res := f.get(t, "acme", valid("scope", "openid profile", "code_challenge", pkce, "code_challenge_method", "S256", "login_hint", "ada"))
	page := res.location(t)
	if page.Path != "/t/acme/login" {
		t.Fatalf("redirect %s", page)
	}
	// The browser opens the page.
	req, _ := http.NewRequest(http.MethodGet, f.url+page.Path+"?"+page.RawQuery, nil)
	shown := send(t, req)
	if shown.StatusCode != http.StatusOK || !strings.Contains(shown.body, `value="ada"`) {
		t.Fatalf("page %d\n%s", shown.StatusCode, shown.body)
	}
	form := url.Values{"login": {"ada@acme.com"}, "password": {password}}
	for _, m := range hidden.FindAllStringSubmatch(shown.body, -1) {
		form.Set(m[1], m[2])
	}
	post := func(form url.Values) reply {
		req, _ := http.NewRequest(http.MethodPost, f.url+"/t/acme/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", publicURL)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		return send(t, req)
	}
	// A wrong password does not use the request up.
	bad := url.Values{}
	for k, v := range form {
		bad[k] = v
	}
	bad.Set("password", "wrong password here")
	if res := post(bad); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", res.StatusCode)
	}
	done := post(form)
	if done.StatusCode != http.StatusFound && done.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: %d\n%s", done.StatusCode, done.body)
	}
	back := done.location(t)
	if !strings.HasPrefix(back.String(), callback+"?code=") || back.Query().Get("state") != "xyz" {
		t.Fatalf("redirect %s", back)
	}
	var cookie *http.Cookie
	for _, c := range done.Cookies() {
		if strings.HasSuffix(c.Name, "tugra_sso") {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || !cookie.Secure {
		t.Fatalf("cookie %v", cookie)
	}
	got, err := f.codes.Redeem(ctx, "acme", back.Query().Get("code"))
	if err != nil {
		t.Fatal(err)
	}
	if got.ClientID != "web" || got.UserID != f.ada.ID || got.CodeChallenge != pkce || got.Nonce != "n-0S6_WzA2Mj" || got.RedirectURI != callback ||
		!slices.Equal(got.Scopes, []string{"openid", "profile"}) || time.Since(got.AuthTime) > time.Minute {
		t.Errorf("code %+v", got)
	}
	// The form cannot be sent a second time.
	if res := post(form); res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
		t.Errorf("second sign-in: %d", res.StatusCode)
	}
	// And the cookie is a session now: the next request needs no sign-in.
	again := f.get(t, "acme", valid("prompt", "none"), withCookie(cookie))
	_ = codeOf(t, again)
}

func TestFlowAfterTheClientChanged(t *testing.T) {
	f := newAuthFixture(t)
	ctx := context.Background()
	exec := func(query string) {
		t.Helper()
		if _, err := f.pool.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	// start stores a request for the client "web" as the endpoint does.
	start := func() login.Completed {
		t.Helper()
		exec(`UPDATE clients SET redirect_uris = ARRAY['` + callback + `'], disabled = false, scopes = ARRAY['openid','profile'] WHERE tenant_id = 'acme' AND id = 'web'`)
		res := f.get(t, "acme", valid())
		taken, err := login.NewStore(f.pool).Take(ctx, "acme", res.location(t).Query().Get("request"))
		if err != nil {
			t.Fatal(err)
		}
		_, session := f.session(t, "acme", f.ada)
		return login.Completed{Tenant: "acme", IssuerURL: f.issuer, Request: taken, User: f.ada, Session: session}
	}
	endpoint := oauth.NewAuthorizeEndpoint(oauth.AuthorizeOptions{
		Pool: f.pool, Codes: f.codes, Audit: audit.NewRecorder(f.pool, discard), Logger: discard,
		Limiter: ratelimit.New(f.pool, make([]byte, 32)), ClientIP: clientip.New(nil), Second: f.second,
	})
	resume := func(c login.Completed) reply {
		w := httptest.NewRecorder()
		endpoint.Continue(w, httptest.NewRequest(http.MethodGet, "/", nil), c)
		res := w.Result()
		b, _ := io.ReadAll(res.Body)
		return reply{res, string(b)}
	}
	t.Run("unchanged", func(t *testing.T) {
		_ = codeOf(t, resume(start()))
	})
	t.Run("redirect URI removed", func(t *testing.T) {
		c := start()
		exec(`UPDATE clients SET redirect_uris = '{}' WHERE tenant_id = 'acme' AND id = 'web'`)
		wantPage(t, resume(c))
	})
	t.Run("client disabled", func(t *testing.T) {
		c := start()
		exec(`UPDATE clients SET disabled = true WHERE tenant_id = 'acme' AND id = 'web'`)
		wantPage(t, resume(c))
	})
	t.Run("scope no longer allowed", func(t *testing.T) {
		c := start()
		exec(`UPDATE clients SET scopes = ARRAY['openid'] WHERE tenant_id = 'acme' AND id = 'web'`)
		wantError(t, resume(c), "invalid_scope")
	})
	t.Run("the client of the page is not the client of the data", func(t *testing.T) {
		c := start()
		c.Request.ClientID = "spa"
		wantPage(t, resume(c))
		c.Request.ClientID = "nobody"
		wantPage(t, resume(c))
	})
	t.Run("data that is not ours", func(t *testing.T) {
		c := start()
		c.Request.Data = []byte("%zz")
		wantPage(t, resume(c))
		c.Request.Data = nil
		wantPage(t, resume(c))
	})
	t.Run("client gone", func(t *testing.T) {
		c := start()
		exec(`DELETE FROM clients WHERE tenant_id = 'acme' AND id = 'web'`)
		wantPage(t, resume(c))
	})
}

func TestFailuresAreAudited(t *testing.T) {
	f := newAuthFixture(t)
	ctx := context.Background()
	// Failures before the redirect URI is trusted are not audited: anybody can send them.
	wantPage(t, f.get(t, "acme", valid("redirect_uri", "https://evil.example.com/")))
	wantError(t, f.get(t, "acme", valid("scope", "admin")), "invalid_scope")
	wantError(t, f.get(t, "acme", valid("prompt", "none")), "login_required")
	events, err := audit.List(ctx, f.pool, "acme", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	var reasons []string
	for _, e := range events {
		if e.Action != "authorization.code_issue" || e.Outcome != audit.Failure || e.Actor.Type != audit.Anonymous || e.Target.ID != "web" {
			t.Errorf("event %+v", e)
		}
		reasons = append(reasons, e.Details["reason"].(string))
	}
	slices.Sort(reasons)
	if !slices.Equal(reasons, []string{"invalid_scope", "login_required"}) {
		t.Errorf("reasons %v", reasons)
	}
	// Past a limit, the requests are still answered, but not all are audited.
	for range 40 {
		wantError(t, f.get(t, "acme", valid("scope", "admin")), "invalid_scope")
	}
	events, _ = audit.List(ctx, f.pool, "acme", 0, 200)
	if len(events) > 31 || len(events) < 25 {
		t.Errorf("%d events for 42 failures", len(events))
	}
}

func TestDiscovery(t *testing.T) {
	get := func(f *authFixture, path string) map[string]any {
		t.Helper()
		res, err := http.Get(f.url + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		var doc map[string]any
		if res.StatusCode == http.StatusOK {
			if err := json.NewDecoder(res.Body).Decode(&doc); err != nil {
				t.Fatal(err)
			}
		}
		return doc
	}
	on := newAuthFixture(t)
	doc := get(on, "/t/acme/.well-known/openid-configuration")
	want := map[string]any{
		"authorization_endpoint":                publicURL + "/t/acme/authorize",
		"response_types_supported":              []any{"code"},
		"response_modes_supported":              []any{"query"},
		"code_challenge_methods_supported":      []any{"S256"},
		"prompt_values_supported":               []any{"none", "login", "consent"},
		"claim_types_supported":                 []any{"normal"},
		"userinfo_endpoint":                     publicURL + "/t/acme/userinfo",
		"scopes_supported":                      []any{"email", "offline_access", "openid", "phone", "profile"},
		"subject_types_supported":               []any{"public"},
		"id_token_signing_alg_values_supported": []any{"RS256"},
		"request_parameter_supported":           false,
		"request_uri_parameter_supported":       false,
		"claims_parameter_supported":            false,
		"grant_types_supported":                 []any{"authorization_code", "client_credentials", "refresh_token"},
		"token_endpoint":                        publicURL + "/t/acme/oauth/token",
		"token_endpoint_auth_methods_supported": []any{"client_secret_basic", "client_secret_post", "none"},
	}
	for k, v := range want {
		if got, _ := json.Marshal(doc[k]); string(got) != mustJSON(v) {
			t.Errorf("%s = %s, want %s", k, got, mustJSON(v))
		}
	}
	// The system realm has no authorization endpoint, and says nothing of one.
	sys := get(on, "/system/.well-known/openid-configuration")
	for _, k := range []string{"authorization_endpoint", "response_types_supported", "code_challenge_methods_supported", "prompt_values_supported", "request_uri_parameter_supported", "userinfo_endpoint", "claims_supported", "scopes_supported"} {
		if _, ok := sys[k]; ok {
			t.Errorf("the system realm advertises %s", k)
		}
	}
	// Without the flag the document is what it was.
	off := newAuthFixture(t, func(o *server.Options) { o.AdvertiseCodeFlow = false })
	doc = get(off, "/t/acme/.well-known/openid-configuration")
	for _, k := range []string{"authorization_endpoint", "response_types_supported", "response_modes_supported", "code_challenge_methods_supported", "prompt_values_supported", "claim_types_supported", "request_parameter_supported", "claims_parameter_supported", "userinfo_endpoint", "claims_supported", "scopes_supported"} {
		if _, ok := doc[k]; ok {
			t.Errorf("discovery advertises %s without the flag", k)
		}
	}
	if got, _ := json.Marshal(doc["grant_types_supported"]); string(got) != `["client_credentials","refresh_token"]` {
		t.Errorf("grants %s", got)
	}
	// A server without the endpoint has no route.
	none := newAuthFixture(t, func(o *server.Options) { o.Authorize = nil })
	req, _ := http.NewRequest(http.MethodGet, none.url+"/t/acme/authorize?"+valid().Encode(), nil)
	if res := send(t, req); res.StatusCode != http.StatusNotFound {
		t.Errorf("status %d", res.StatusCode)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestCodeStore(t *testing.T) {
	f := newAuthFixture(t)
	ctx := context.Background()
	_, session := f.session(t, "acme", f.ada)
	issue := func() string {
		t.Helper()
		v, err := f.codes.Issue(ctx, "acme", oauth.Code{
			ClientID: "web", UserID: f.ada.ID, SSOSessionID: session.ID, RedirectURI: callback, Scopes: []string{"openid"}, AuthTime: session.AuthTime,
		})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	t.Run("the value is random and only its hash is stored", func(t *testing.T) {
		a, b := issue(), issue()
		if a == b || len(a) != 43 {
			t.Fatalf("%q %q", a, b)
		}
		var n int
		if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM authorization_codes WHERE hash IN ($1, $2)`, []byte(a), []byte(b)).Scan(&n); err != nil || n != 0 {
			t.Errorf("the value is stored: %d %v", n, err)
		}
		ha := sha256.Sum256([]byte(a))
		if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM authorization_codes WHERE hash = $1`, ha[:]).Scan(&n); err != nil || n != 1 {
			t.Errorf("the hash is not stored: %d %v", n, err)
		}
	})
	t.Run("works once", func(t *testing.T) {
		c := issue()
		if _, err := f.codes.Redeem(ctx, "acme", c); err != nil {
			t.Fatal(err)
		}
		_, err := f.codes.Redeem(ctx, "acme", c)
		var reuse *oauth.ReuseError
		if !errors.Is(err, oauth.ErrCodeReused) || !errors.As(err, &reuse) || reuse.Code.ClientID != "web" || reuse.Code.SSOSessionID != session.ID || reuse.Code.UserID != f.ada.ID {
			t.Fatalf("second use: %v", err)
		}
		if errors.Is(err, oauth.ErrInvalidCode) || reuse.Error() == "" {
			t.Error("a reuse is told as an invalid code")
		}
	})
	t.Run("at the same moment, across replicas, one wins", func(t *testing.T) {
		c := issue()
		other := oauth.NewCodes(f.pool)
		var wg sync.WaitGroup
		results := make(chan error, 20)
		for i := range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				codes := f.codes
				if i%2 == 1 {
					codes = other
				}
				_, err := codes.Redeem(ctx, "acme", c)
				results <- err
			}()
		}
		wg.Wait()
		close(results)
		var won, reused int
		for err := range results {
			switch {
			case err == nil:
				won++
			case errors.Is(err, oauth.ErrCodeReused):
				reused++
			default:
				t.Errorf("unexpected %v", err)
			}
		}
		if won != 1 || reused != 19 {
			t.Errorf("%d won, %d reused", won, reused)
		}
	})
	t.Run("expires", func(t *testing.T) {
		c := issue()
		if _, err := f.pool.Exec(ctx, `UPDATE authorization_codes SET expires_at = now() - interval '1 second' WHERE tenant_id = 'acme'`); err != nil {
			t.Fatal(err)
		}
		if _, err := f.codes.Redeem(ctx, "acme", c); !errors.Is(err, oauth.ErrInvalidCode) {
			t.Errorf("expired: %v", err)
		}
	})
	t.Run("lives for a minute", func(t *testing.T) {
		before := time.Now()
		issue()
		var expires time.Time
		if err := f.pool.QueryRow(ctx, `SELECT max(expires_at) FROM authorization_codes`).Scan(&expires); err != nil {
			t.Fatal(err)
		}
		if d := expires.Sub(before); d < 55*time.Second || d > 65*time.Second {
			t.Errorf("lifetime %s", d)
		}
	})
	t.Run("is of one tenant", func(t *testing.T) {
		c := issue()
		if _, err := f.codes.Redeem(ctx, "globex", c); !errors.Is(err, oauth.ErrInvalidCode) {
			t.Errorf("another tenant: %v", err)
		}
		if _, err := f.codes.Redeem(ctx, "acme", c); err != nil {
			t.Errorf("the code was used up by another tenant: %v", err)
		}
	})
	t.Run("garbage is invalid", func(t *testing.T) {
		for _, c := range []string{"", "x", strings.Repeat("A", 43), strings.Repeat("A", 44), strings.Repeat("!", 43), issue() + "=", "\x00"} {
			if _, err := f.codes.Redeem(ctx, "acme", c); !errors.Is(err, oauth.ErrInvalidCode) {
				t.Errorf("%q: %v", c, err)
			}
		}
	})
	t.Run("needs everything", func(t *testing.T) {
		good := oauth.Code{ClientID: "web", UserID: f.ada.ID, SSOSessionID: session.ID, RedirectURI: callback, Scopes: []string{"openid"}, AuthTime: session.AuthTime}
		for name, c := range map[string]oauth.Code{
			"client": {UserID: f.ada.ID, SSOSessionID: session.ID, RedirectURI: callback, Scopes: []string{"openid"}, AuthTime: session.AuthTime},
			"user":   {ClientID: "web", SSOSessionID: session.ID, RedirectURI: callback, Scopes: []string{"openid"}, AuthTime: session.AuthTime},
			"sso":    {ClientID: "web", UserID: f.ada.ID, RedirectURI: callback, Scopes: []string{"openid"}, AuthTime: session.AuthTime},
			"uri":    {ClientID: "web", UserID: f.ada.ID, SSOSessionID: session.ID, Scopes: []string{"openid"}, AuthTime: session.AuthTime},
			"scope":  {ClientID: "web", UserID: f.ada.ID, SSOSessionID: session.ID, RedirectURI: callback, AuthTime: session.AuthTime},
			"time":   {ClientID: "web", UserID: f.ada.ID, SSOSessionID: session.ID, RedirectURI: callback, Scopes: []string{"openid"}},
		} {
			if _, err := f.codes.Issue(ctx, "acme", c); err == nil {
				t.Errorf("a code without %s", name)
			}
		}
		if _, err := f.codes.Issue(ctx, "", good); err == nil {
			t.Error("a code without a tenant")
		}
		// A client or a session of another tenant does not exist for the code.
		if _, err := f.codes.Issue(ctx, "globex", good); err == nil {
			t.Error("a code for a client of another tenant")
		}
	})
	t.Run("purge", func(t *testing.T) {
		if _, err := f.pool.Exec(ctx, `DELETE FROM authorization_codes`); err != nil {
			t.Fatal(err)
		}
		fresh, used, expired, usedLong, oldUsed := issue(), issue(), issue(), issue(), issue()
		if _, err := f.codes.Redeem(ctx, "acme", used); err != nil {
			t.Fatal(err)
		}
		for _, c := range []string{usedLong, oldUsed} {
			if _, err := f.codes.Redeem(ctx, "acme", c); err != nil {
				t.Fatal(err)
			}
		}
		set := func(code, expr string) {
			t.Helper()
			h := sha256.Sum256([]byte(code))
			if _, err := f.pool.Exec(ctx, `UPDATE authorization_codes SET expires_at = `+expr+` WHERE hash = $1`, h[:]); err != nil {
				t.Fatal(err)
			}
		}
		set(expired, `now() - interval '1 minute'`)
		set(usedLong, `now() - interval '23 hours'`)
		set(oldUsed, `now() - interval '25 hours'`)
		if err := oauth.PurgeCodes(ctx, f.pool); err != nil {
			t.Fatal(err)
		}
		if _, err := f.codes.Redeem(ctx, "acme", fresh); err != nil {
			t.Errorf("a fresh code was purged: %v", err)
		}
		// Used codes stay, so that their reuse is found; the old one goes.
		for code, want := range map[string]error{used: oauth.ErrCodeReused, usedLong: oauth.ErrCodeReused, oldUsed: oauth.ErrInvalidCode, expired: oauth.ErrInvalidCode} {
			if _, err := f.codes.Redeem(ctx, "acme", code); !errors.Is(err, want) {
				t.Errorf("after the purge: %v, want %v", err, want)
			}
		}
		var n int
		if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM authorization_codes`).Scan(&n); err != nil || n != 3 {
			t.Errorf("%d rows left, %v", n, err)
		}
	})
	t.Run("goes with its client, its user and its session", func(t *testing.T) {
		c := issue()
		if _, err := f.pool.Exec(ctx, `DELETE FROM sso_sessions WHERE id = $1`, session.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := f.codes.Redeem(ctx, "acme", c); !errors.Is(err, oauth.ErrInvalidCode) {
			t.Errorf("code of a deleted session: %v", err)
		}
	})
	t.Run("errors", func(t *testing.T) {
		dead, err := db.Open(ctx, dbtest.New(t), discard)
		if err != nil {
			t.Fatal(err)
		}
		dead.Close()
		closed := oauth.NewCodes(dead)
		if _, err := closed.Redeem(ctx, "acme", newValidCode()); err == nil || errors.Is(err, oauth.ErrInvalidCode) {
			t.Errorf("redeem on a closed pool: %v", err)
		}
		if _, err := closed.Issue(ctx, "acme", oauth.Code{ClientID: "web", UserID: f.ada.ID, SSOSessionID: pgtype.UUID{Bytes: [16]byte{1}, Valid: true}, RedirectURI: callback, Scopes: []string{"openid"}, AuthTime: time.Now()}); err == nil {
			t.Error("issue on a closed pool")
		}
		if err := oauth.PurgeCodes(ctx, dead); err == nil {
			t.Error("purge on a closed pool")
		}
	})
}

func newValidCode() string { return strings.Repeat("A", 43) }

// The built-in sign-in page holds the user to the id_token_hint as well.
func TestSignInPageKeepsToTheIDTokenHint(t *testing.T) {
	f := newAuthFixture(t)
	for name, c := range map[string]struct {
		hinted directory.User
		want   bool
	}{"another user": {f.bob, false}, "the same user": {f.ada, true}} {
		page := f.get(t, "acme", valid("id_token_hint", f.idToken(t, "acme", directory.UUIDString(c.hinted.ID), "web"))).location(t)
		req, _ := http.NewRequest(http.MethodGet, f.url+page.Path+"?"+page.RawQuery, nil)
		shown := send(t, req)
		form := url.Values{"login": {"ada@acme.com"}, "password": {password}}
		for _, m := range hidden.FindAllStringSubmatch(shown.body, -1) {
			form.Set(m[1], m[2])
		}
		req, _ = http.NewRequest(http.MethodPost, f.url+page.Path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", publicURL)
		for _, cookie := range shown.Cookies() {
			req.AddCookie(cookie)
		}
		res := send(t, req)
		t.Log(name)
		if c.want {
			_ = codeOf(t, res)
		} else {
			wantError(t, res, "login_required")
		}
	}
}

func TestSignInRequestsAreLimitedPerAddressAndPerTenant(t *testing.T) {
	f := newAuthFixture(t)
	var last reply
	for range ratelimit.LoginRequest.Source.Max {
		last = f.get(t, "acme", valid())
		if !strings.HasPrefix(last.location(t).String(), f.issuer+"/login?request=") {
			t.Fatalf("a request within the limit: %s", last.location(t))
		}
	}
	last = f.get(t, "acme", valid())
	wantError(t, last, "temporarily_unavailable")
	if strings.Contains(last.location(t).Query().Get("error_description"), "request=") || last.location(t).Query().Get("state") != "xyz" {
		t.Errorf("the error: %s", last.location(t))
	}
	count := func() (n int) {
		if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM login_requests WHERE tenant_id = 'acme'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != ratelimit.LoginRequest.Source.Max {
		t.Errorf("%d rows stored, want %d", n, ratelimit.LoginRequest.Source.Max)
	}
	// Another tenant is not limited by this address's counter.
	if res := f.get(t, "globex", valid("redirect_uri", "https://globex.example.com/cb")); res.StatusCode != http.StatusFound || strings.Contains(res.location(t).String(), "error=") {
		t.Errorf("globex: %s", res.location(t))
	}
	// The tenant counter: used up by many addresses, it refuses a new one.
	other := func(r *http.Request) { r.Header.Set("X-Forwarded-For", "203.0.113.77") }
	if _, err := f.pool.Exec(context.Background(), `UPDATE rate_limits SET attempts = 50000 WHERE window_seconds = 900`); err != nil {
		t.Fatal(err)
	}
	wantError(t, f.get(t, "acme", valid(), other), "temporarily_unavailable")
	if n := count(); n != ratelimit.LoginRequest.Source.Max {
		t.Errorf("%d rows after the tenant limit", n)
	}
}
