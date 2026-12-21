package oauth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tugrahq/tugra/examples/customlogin"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/oauth"
)

const loginPage = "https://login.example.com/start"

// started is a sign-in that waits at the application of the "custom" client.
type started struct {
	challenge string
	cookie    *http.Cookie
}

func custom(extra ...string) url.Values {
	return valid(append([]string{"client_id", "custom", "scope", "openid"}, extra...)...)
}

func (f *authFixture) start(t *testing.T, q url.Values, mods ...func(*http.Request)) started {
	t.Helper()
	res := f.get(t, "acme", q, mods...)
	loc := res.location(t)
	if res.StatusCode != http.StatusFound || !strings.HasPrefix(loc.String(), loginPage+"?login_challenge=") {
		t.Fatalf("status %d, redirect %s\n%s", res.StatusCode, loc, res.body)
	}
	cookies := res.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("%d cookies", len(cookies))
	}
	return started{challenge: loc.Query().Get("login_challenge"), cookie: cookies[0]}
}

// api calls a login challenge endpoint of acme as the client.
func (f *authFixture) api(t *testing.T, client, secret, method, path, body string) reply {
	t.Helper()
	req, _ := http.NewRequest(method, f.url+"/t/acme/login-challenges/"+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if client != "" {
		req.SetBasicAuth(client, secret)
	}
	return send(t, req)
}

// web calls as the login client of "custom".
func (f *authFixture) web(t *testing.T, method, path, body string) reply {
	t.Helper()
	return f.api(t, "web", f.secrets["acme/web"], method, path, body)
}

func acceptBody(subject string, authTime time.Time) string {
	return `{"subject":"` + subject + `","auth_time":` + strconv.FormatInt(authTime.Unix(), 10) + `}`
}

func (f *authFixture) accept(t *testing.T, challenge string, u directory.User) reply {
	t.Helper()
	return f.web(t, http.MethodPost, challenge+"/accept", acceptBody(directory.UUIDString(u.ID), time.Now()))
}

func wantJSONError(t *testing.T, res reply, status int, code string) {
	t.Helper()
	var body map[string]any
	_ = json.Unmarshal([]byte(res.body), &body)
	if res.StatusCode != status || body["error"] != code {
		t.Fatalf("%d %s, want %d %s", res.StatusCode, res.body, status, code)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", res.Header.Get("Cache-Control"))
	}
}

// redirectTo returns the URL of an accept or reject answer.
func (f *authFixture) redirectTo(t *testing.T, res reply) string {
	t.Helper()
	var body struct {
		RedirectTo string `json:"redirect_to"`
	}
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(res.body), &body) != nil {
		t.Fatalf("%d %s", res.StatusCode, res.body)
	}
	if !strings.HasPrefix(body.RedirectTo, f.issuer+"/login/complete?login_verifier=") {
		t.Fatalf("redirect_to %q", body.RedirectTo)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", res.Header.Get("Cache-Control"))
	}
	return body.RedirectTo
}

// follow opens the URL in a browser that has the cookies.
func (f *authFixture) follow(t *testing.T, to string, cookies ...*http.Cookie) reply {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.url+strings.TrimPrefix(to, publicURL), nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return send(t, req)
}

func ssoCookie(res reply) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == "__Secure-tugra_sso" {
			return c
		}
	}
	return nil
}

func TestCustomLogin(t *testing.T) {
	f := newAuthFixture(t)
	s := f.start(t, custom("login_hint", "ada@acme.com"))
	c := s.cookie
	if !strings.HasPrefix(c.Name, "__Secure-tugra_login_") || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/t/acme" || c.MaxAge <= 0 || c.MaxAge > 3600 {
		t.Errorf("cookie %v", c)
	}

	res := f.web(t, http.MethodGet, s.challenge, "")
	var info struct {
		Client struct {
			ID string `json:"client_id"`
		} `json:"client"`
		Scopes    []string `json:"scopes"`
		Prompt    []string `json:"prompt"`
		LoginHint string   `json:"login_hint"`
	}
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(res.body), &info) != nil {
		t.Fatalf("%d %s", res.StatusCode, res.body)
	}
	if info.Client.ID != "custom" || strings.Join(info.Scopes, " ") != "openid" || len(info.Prompt) != 0 || info.LoginHint != "ada@acme.com" || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("%s %v", res.body, res.Header)
	}

	authTime := time.Now().Add(-time.Hour).Truncate(time.Second)
	body := `{"subject":"` + directory.UUIDString(f.ada.ID) + `","auth_time":` + strconv.FormatInt(authTime.Unix(), 10) + `,"context":{"method":"ldap"}}`
	to := f.redirectTo(t, f.web(t, http.MethodPost, s.challenge+"/accept", body))
	done := f.follow(t, to, s.cookie)
	loc := done.location(t)
	if done.StatusCode != http.StatusFound || !strings.HasPrefix(loc.String(), callback+"?") || loc.Query().Get("code") == "" || loc.Query().Get("state") != "xyz" {
		t.Fatalf("%d %s\n%s", done.StatusCode, loc, done.body)
	}
	sso := ssoCookie(done)
	if sso == nil {
		t.Fatal("no single sign-on cookie")
	}
	for _, got := range done.Cookies() {
		if got.Name == s.cookie.Name && got.MaxAge >= 0 {
			t.Error("the binding cookie is kept")
		}
	}
	var stored time.Time
	var data string
	if err := f.pool.QueryRow(context.Background(), `SELECT auth_time, login_context::text FROM sso_sessions WHERE user_id = $1`, f.ada.ID).Scan(&stored, &data); err != nil {
		t.Fatal(err)
	}
	if !stored.Equal(authTime) || !strings.Contains(data, "ldap") {
		t.Errorf("auth_time %s, context %s", stored, data)
	}
	tok := f.exchange(t, "acme", "custom", f.secrets["acme/custom"], url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {callback},
	})
	if tok.status != http.StatusOK {
		t.Fatalf("exchange: %d %s", tok.status, tok.body)
	}
	// Single sign-on: another client needs no new sign-in.
	_ = codeOf(t, f.get(t, "acme", valid(), withCookie(sso)))

	// Both the challenge and the verifier work once.
	wantPage(t, f.follow(t, to, s.cookie))
	wantJSONError(t, f.accept(t, s.challenge, f.ada), http.StatusNotFound, "not_found")
	wantJSONError(t, f.web(t, http.MethodGet, s.challenge, ""), http.StatusNotFound, "not_found")
	wantJSONError(t, f.web(t, http.MethodPost, s.challenge+"/reject", `{"error":"access_denied"}`), http.StatusNotFound, "not_found")

	for _, action := range []string{"login_challenge.create", "login_challenge.accept", "user.sign_in"} {
		events := f.auditActions(t, "acme", action)
		if len(events) != 1 || events[0].Outcome != "success" {
			t.Errorf("%s: %+v", action, events)
		}
	}
	if e := f.auditActions(t, "acme", "login_challenge.accept")[0]; e.Actor.ID != "web" || e.Target.ID != directory.UUIDString(f.ada.ID) || e.Details["client"] != "custom" {
		t.Errorf("%+v", e)
	}
	verifier, _ := url.Parse(to)
	for _, secret := range []string{s.challenge, verifier.Query().Get("login_verifier"), s.cookie.Value, "ldap"} {
		if strings.Contains(f.logs.String(), secret) {
			t.Errorf("the log holds %q", secret)
		}
	}

	// Deleting the user removes what the application said about the sign-in.
	if err := directory.SetState(context.Background(), f.pool, "acme", f.ada.ID, "deleted"); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM sso_sessions WHERE login_context IS NOT NULL`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d contexts left, %v", left, err)
	}
}

func TestLoginChallengeBinding(t *testing.T) {
	f := newAuthFixture(t)
	s := f.start(t, custom())
	other := f.start(t, custom())
	to := f.redirectTo(t, f.accept(t, s.challenge, f.ada))

	wrong := *s.cookie
	wrong.Value = other.cookie.Value
	for name, cookies := range map[string][]*http.Cookie{"none": nil, "of another sign-in": {other.cookie}, "wrong value": {&wrong}} {
		res := f.follow(t, to, cookies...)
		wantPage(t, res)
		if ssoCookie(res) != nil {
			t.Errorf("%s: signed in", name)
		}
	}
	var n int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM sso_sessions`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d sessions, %v", n, err)
	}
	// Another browser cannot use it up.
	_ = codeOf(t, f.follow(t, to, s.cookie))

	// Of many requests at the same moment one gets a code.
	to = f.redirectTo(t, f.accept(t, other.challenge, f.ada))
	var codes atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			req, _ := http.NewRequest(http.MethodGet, f.url+strings.TrimPrefix(to, publicURL), nil)
			req.AddCookie(other.cookie)
			res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
			if err != nil {
				return
			}
			_ = res.Body.Close()
			if res.StatusCode == http.StatusFound {
				codes.Add(1)
			}
		})
	}
	wg.Wait()
	if codes.Load() != 1 {
		t.Errorf("%d codes", codes.Load())
	}
}

func TestLoginChallengeClients(t *testing.T) {
	f := newAuthFixture(t)
	s := f.start(t, custom())
	accept := acceptBody(directory.UUIDString(f.ada.ID), time.Now())
	for name, tc := range map[string]struct {
		client, secret string
		status         int
		code           string
	}{
		"no credentials":       {"", "", http.StatusUnauthorized, "invalid_client"},
		"wrong secret":         {"web", "wrong", http.StatusUnauthorized, "invalid_client"},
		"public client":        {"spa", "x", http.StatusUnauthorized, "invalid_client"},
		"not the login_client": {"web2", f.secrets["acme/web2"], http.StatusNotFound, "not_found"},
		"the client itself":    {"custom", f.secrets["acme/custom"], http.StatusNotFound, "not_found"},
		"other tenant":         {"web", f.secrets["globex/web"], http.StatusUnauthorized, "invalid_client"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, call := range [][3]string{
				{http.MethodGet, s.challenge, ""},
				{http.MethodPost, s.challenge + "/accept", accept},
				{http.MethodPost, s.challenge + "/reject", `{"error":"access_denied"}`},
			} {
				res := f.api(t, tc.client, tc.secret, call[0], call[1], call[2])
				wantJSONError(t, res, tc.status, tc.code)
			}
		})
	}
	// A challenge of acme is nothing at globex.
	req, _ := http.NewRequest(http.MethodGet, f.url+"/t/globex/login-challenges/"+s.challenge, nil)
	req.SetBasicAuth("web", f.secrets["globex/web"])
	wantJSONError(t, send(t, req), http.StatusNotFound, "not_found")
	for _, challenge := range []string{"nothing", strings.Repeat("A", 43), strings.Repeat("A", 500)} {
		wantJSONError(t, f.web(t, http.MethodGet, challenge, ""), http.StatusNotFound, "not_found")
	}
	_ = f.redirectTo(t, f.web(t, http.MethodPost, s.challenge+"/accept", accept))

	// Without a usable login client nobody is sent to the application.
	for _, sql := range []string{
		`UPDATE clients SET disabled = true WHERE tenant_id = 'acme' AND id = 'web'`,
		`UPDATE clients SET login_client = 'spa' WHERE tenant_id = 'acme' AND id = 'custom'`,
		`UPDATE clients SET login_client = 'nobody' WHERE tenant_id = 'acme' AND id = 'custom'`,
	} {
		if _, err := f.pool.Exec(context.Background(), sql); err != nil {
			t.Fatal(err)
		}
		wantError(t, f.get(t, "acme", custom()), "temporarily_unavailable")
	}
}

func TestLoginChallengeAccept(t *testing.T) {
	f := newAuthFixture(t)
	ctx := context.Background()
	var globex string
	if err := f.pool.QueryRow(ctx, `SELECT id FROM users WHERE tenant_id = 'globex'`).Scan(&globex); err != nil {
		t.Fatal(err)
	}
	s := f.start(t, custom())
	ada, now := directory.UUIDString(f.ada.ID), time.Now()
	for name, tc := range map[string]struct{ body, code string }{
		"subject of another tenant": {acceptBody(globex, now), "invalid_subject"},
		"unknown subject":           {acceptBody("00000000-0000-0000-0000-000000000000", now), "invalid_subject"},
		"subject that is no id":     {acceptBody("ada", now), "invalid_subject"},
		"no subject":                {acceptBody("", now), "invalid_subject"},
		"no auth_time":              {`{"subject":"` + ada + `"}`, "invalid_request"},
		"auth_time in the future":   {acceptBody(ada, now.Add(time.Hour)), "invalid_request"},
		"auth_time too long ago":    {acceptBody(ada, now.Add(-48*time.Hour)), "invalid_request"},
		"context is not an object":  {`{"subject":"` + ada + `","auth_time":1,"context":[1]}`, "invalid_request"},
		"context too large":         {`{"subject":"` + ada + `","auth_time":1,"context":{"a":"` + strings.Repeat("a", 3000) + `"}}`, "invalid_request"},
		"two documents":             {acceptBody(ada, now) + `{}`, "invalid_request"},
		"not JSON":                  {`x`, "invalid_request"},
	} {
		t.Run(name, func(t *testing.T) {
			wantJSONError(t, f.web(t, http.MethodPost, s.challenge+"/accept", tc.body), http.StatusBadRequest, tc.code)
		})
	}
	if _, err := f.pool.Exec(ctx, `UPDATE users SET state = 'suspended' WHERE id = $1`, f.bob.ID); err != nil {
		t.Fatal(err)
	}
	wantJSONError(t, f.accept(t, s.challenge, f.bob), http.StatusBadRequest, "invalid_subject")
	// None of it used the challenge up.
	to := f.redirectTo(t, f.accept(t, s.challenge, f.ada))

	// A user who is suspended before the browser arrives gets no session.
	if _, err := f.pool.Exec(ctx, `UPDATE users SET state = 'suspended' WHERE id = $1`, f.ada.ID); err != nil {
		t.Fatal(err)
	}
	res := f.follow(t, to, s.cookie)
	wantError(t, res, "access_denied")
	if ssoCookie(res) != nil {
		t.Error("signed in")
	}
}

func TestLoginChallengeFreshSignIn(t *testing.T) {
	f := newAuthFixture(t)
	old := time.Now().Add(-time.Hour)
	for name, q := range map[string]url.Values{
		"prompt=login": custom("prompt", "login"),
		"max_age=0":    custom("max_age", "0"),
		"max_age=600":  custom("max_age", "600"),
	} {
		t.Run(name, func(t *testing.T) {
			cookie, _ := f.session(t, "acme", f.ada)
			if name == "max_age=600" {
				cookie.Value = ""
			}
			s := f.start(t, q, withCookie(cookie))
			wantJSONError(t, f.web(t, http.MethodPost, s.challenge+"/accept", acceptBody(directory.UUIDString(f.ada.ID), old)), http.StatusBadRequest, "login_required")
			_ = codeOf(t, f.follow(t, f.redirectTo(t, f.accept(t, s.challenge, f.ada)), s.cookie))
		})
	}
	t.Run("id_token_hint", func(t *testing.T) {
		s := f.start(t, custom("id_token_hint", f.idToken(t, "acme", directory.UUIDString(f.ada.ID), "custom")))
		wantJSONError(t, f.accept(t, s.challenge, f.bob), http.StatusBadRequest, "invalid_subject")
		_ = f.redirectTo(t, f.accept(t, s.challenge, f.ada))
	})
	t.Run("the earlier session is replaced", func(t *testing.T) {
		cookie, session := f.session(t, "acme", f.bob)
		s := f.start(t, custom("prompt", "login"), withCookie(cookie))
		_ = codeOf(t, f.follow(t, f.redirectTo(t, f.accept(t, s.challenge, f.ada)), s.cookie, cookie))
		if !f.ssoEnded(t, directory.UUIDString(session.ID)) {
			t.Error("the earlier session is open")
		}
	})
}

func TestLoginChallengeReject(t *testing.T) {
	f := newAuthFixture(t)
	for _, code := range []string{"access_denied", "login_required", "interaction_required", "temporarily_unavailable"} {
		s := f.start(t, custom())
		to := f.redirectTo(t, f.web(t, http.MethodPost, s.challenge+"/reject", `{"error":"`+code+`"}`))
		wantPage(t, f.follow(t, to))
		res := f.follow(t, to, s.cookie)
		q := wantError(t, res, code)
		if q.Get("state") != "xyz" || ssoCookie(res) != nil {
			t.Errorf("%s: %v", code, q)
		}
		wantPage(t, f.follow(t, to, s.cookie))
		wantJSONError(t, f.accept(t, s.challenge, f.ada), http.StatusNotFound, "not_found")
	}
	s := f.start(t, custom())
	for _, body := range []string{`{"error":"server_error"}`, `{"error":""}`, `{}`, `x`} {
		wantJSONError(t, f.web(t, http.MethodPost, s.challenge+"/reject", body), http.StatusBadRequest, "invalid_request")
	}
	events := f.auditActions(t, "acme", "login_challenge.reject")
	if len(events) != 4 || events[0].Actor.ID != "web" || events[0].Details["reason"] == nil {
		t.Errorf("%+v", events)
	}
}

func TestLoginChallengeExpiry(t *testing.T) {
	f := newAuthFixture(t)
	expire := func() {
		t.Helper()
		if _, err := f.pool.Exec(context.Background(), `UPDATE one_time_tokens SET expires_at = now()`); err != nil {
			t.Fatal(err)
		}
	}
	s := f.start(t, custom())
	var ttl time.Duration
	if err := f.pool.QueryRow(context.Background(), `SELECT expires_at - created_at FROM one_time_tokens`).Scan(&ttl); err != nil || ttl > oauth.LoginChallengeTTL {
		t.Errorf("lives %s, %v", ttl, err)
	}
	expire()
	wantJSONError(t, f.web(t, http.MethodGet, s.challenge, ""), http.StatusNotFound, "not_found")
	wantJSONError(t, f.accept(t, s.challenge, f.ada), http.StatusNotFound, "not_found")

	s = f.start(t, custom())
	to := f.redirectTo(t, f.accept(t, s.challenge, f.ada))
	expire()
	wantPage(t, f.follow(t, to, s.cookie))
}

// A client that changed while the user signed in cannot be used any more.
func TestLoginChallengeClientChanged(t *testing.T) {
	f := newAuthFixture(t)
	s := f.start(t, custom())
	to := f.redirectTo(t, f.accept(t, s.challenge, f.ada))
	waiting := f.start(t, custom())
	if _, err := f.pool.Exec(context.Background(), `UPDATE clients SET disabled = true WHERE tenant_id = 'acme' AND id = 'custom'`); err != nil {
		t.Fatal(err)
	}
	res := f.follow(t, to, s.cookie)
	wantPage(t, res)
	if ssoCookie(res) != nil {
		t.Error("signed in")
	}
	wantJSONError(t, f.accept(t, waiting.challenge, f.ada), http.StatusNotFound, "not_found")
}

func TestLoginChallengeRateLimit(t *testing.T) {
	f := newAuthFixture(t)
	s := f.start(t, custom())
	var res reply
	for range 31 {
		res = f.api(t, "web", "wrong", http.MethodGet, s.challenge, "")
	}
	wantJSONError(t, res, http.StatusTooManyRequests, "too_many_attempts")
	if res.Header.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}

	// An address cannot create challenges without end.
	for range 100 {
		res = f.get(t, "acme", custom())
	}
	wantError(t, res, "temporarily_unavailable")
	var n int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM one_time_tokens`).Scan(&n); err != nil || n != 100 {
		t.Errorf("%d challenges, %v", n, err)
	}
}

// toFixture sends the calls of an application that knows Tugra by its public URL
// to the server of the test.
type toFixture string

func (base toFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	to, err := url.Parse(string(base))
	if err != nil {
		return nil, err
	}
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host, r.Host = to.Scheme, to.Host, ""
	return http.DefaultTransport.RoundTrip(r)
}

// The example application signs a user in against the real endpoints.
func TestExampleLoginApplication(t *testing.T) {
	f := newAuthFixture(t)
	app := httptest.NewServer(customlogin.Handler(customlogin.Config{
		Issuer: f.issuer, ClientID: "web", ClientSecret: f.secrets["acme/web"],
		Authenticate: func(context.Context, string, string) (string, bool) { return directory.UUIDString(f.ada.ID), true },
		HTTP:         &http.Client{Transport: toFixture(f.url)},
	}))
	defer app.Close()
	for _, action := range []string{"accept", "reject"} {
		s := f.start(t, custom())
		req, _ := http.NewRequest(http.MethodGet, app.URL+"/login?login_challenge="+s.challenge, nil)
		if res := send(t, req); res.StatusCode != http.StatusOK || !strings.Contains(res.body, s.challenge) {
			t.Fatalf("form: %d %s", res.StatusCode, res.body)
		}
		req, _ = http.NewRequest(http.MethodPost, app.URL+"/login", strings.NewReader(url.Values{"login_challenge": {s.challenge}, "action": {action}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res := send(t, req)
		done := f.follow(t, res.location(t).String(), s.cookie)
		if action == "accept" {
			_ = codeOf(t, done)
		} else {
			wantError(t, done, "access_denied")
		}
	}
}

// An answer of an application that may not sign users in any more is not used.
func TestLoginChallengeLoginClientChanged(t *testing.T) {
	for _, sql := range []string{
		`UPDATE clients SET login_client = 'web2' WHERE tenant_id = 'acme' AND id = 'custom'`,
		`UPDATE clients SET disabled = true WHERE tenant_id = 'acme' AND id = 'web'`,
		`UPDATE clients SET login_url = '', login_client = '' WHERE tenant_id = 'acme' AND id = 'custom'`,
	} {
		f := newAuthFixture(t)
		s := f.start(t, custom())
		to := f.redirectTo(t, f.accept(t, s.challenge, f.ada))
		if _, err := f.pool.Exec(context.Background(), sql); err != nil {
			t.Fatal(err)
		}
		res := f.follow(t, to, s.cookie)
		wantError(t, res, "access_denied")
		if ssoCookie(res) != nil {
			t.Errorf("%s: signed in", sql)
		}
	}
}
