package oauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/oauth"
)

const verifier = "a-verifier-of-at-least-43-characters-0123456789"

type tokenReply struct {
	status int
	header http.Header
	body   map[string]any
}

// exchange posts form to the token endpoint of tenant. A secret is sent with
// HTTP Basic authentication, and the client id also in the form.
func (f *authFixture) exchange(t *testing.T, tenant, clientID, secret string, form url.Values, mods ...func(*http.Request)) tokenReply {
	t.Helper()
	if clientID != "" && form.Get("client_id") == "" && secret == "" {
		form.Set("client_id", clientID)
	}
	req, err := http.NewRequest(http.MethodPost, f.url+"/t/"+tenant+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if secret != "" {
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	}
	for _, m := range mods {
		m(req)
	}
	res := send(t, req)
	out := tokenReply{status: res.StatusCode, header: res.Header}
	_ = json.Unmarshal([]byte(res.body), &out.body)
	return out
}

func plainForm(code string) url.Values { return codeForm(code) }

func codeForm(code string, extra ...string) url.Values {
	v := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {verifier}}
	for i := 0; i < len(extra); i += 2 {
		if extra[i+1] == "-" {
			v.Del(extra[i])
		} else {
			v.Set(extra[i], extra[i+1])
		}
	}
	return v
}

// authorize runs the authorization endpoint for the user with a session and
// returns the code and the single sign-on session.
func (f *authFixture) authorize(t *testing.T, client string, extra ...string) string {
	t.Helper()
	cookie, _ := f.session(t, "acme", f.ada)
	return f.authorizeWith(t, cookie, client, extra...)
}

func (f *authFixture) authorizeWith(t *testing.T, cookie *http.Cookie, client string, extra ...string) string {
	t.Helper()
	q := valid("client_id", client, "code_challenge", pkce, "code_challenge_method", "S256")
	switch client {
	case "spa":
		q.Set("redirect_uri", "https://spa.example.com/cb")
	case "app":
		q.Set("redirect_uri", "https://app2.example.com/cb")
		q.Set("scope", "openid profile offline_access")
	case "cli":
		q.Set("redirect_uri", "http://127.0.0.1/cb")
		q.Set("scope", "openid")
	}
	for i := 0; i < len(extra); i += 2 {
		if extra[i+1] == "-" {
			q.Del(extra[i])
		} else {
			q.Set(extra[i], extra[i+1])
		}
	}
	return codeOf(t, f.get(t, "acme", q, withCookie(cookie)))
}

func (f *authFixture) claims(t *testing.T, tenant, accessToken string) map[string]any {
	t.Helper()
	set, err := f.keys.Public(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.ParseSigned(accessToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]any
	if err := parsed.Claims(set, &all); err != nil {
		t.Fatal(err)
	}
	return all
}

func wantGrantError(t *testing.T, res tokenReply, status int, code string) {
	t.Helper()
	if res.status != status || res.body["error"] != code || res.body["access_token"] != nil || res.body["refresh_token"] != nil {
		t.Fatalf("%d %v, want %d %s", res.status, res.body, status, code)
	}
	if res.header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", res.header.Get("Cache-Control"))
	}
}

func (f *authFixture) auditActions(t *testing.T, tenant, action string) []audit.Stored {
	t.Helper()
	events, err := audit.List(context.Background(), f.pool, tenant, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(events, func(e audit.Stored) bool { return e.Action != action })
}

func (f *authFixture) sessionEnded(t *testing.T, id string) bool {
	t.Helper()
	var uid pgtype.UUID
	if err := uid.Scan(id); err != nil {
		t.Fatal(err)
	}
	var ended pgtype.Timestamptz
	err := f.pool.QueryRow(context.Background(), "SELECT ended_at FROM sessions WHERE tenant_id = 'acme' AND id = $1", uid).Scan(&ended)
	if err != nil {
		t.Fatal(err)
	}
	return ended.Valid
}

func TestCodeGrantFullFlow(t *testing.T) {
	f := newAuthFixture(t)
	cookie, sso := f.session(t, "acme", f.ada)

	// A confidential client, with offline_access.
	code := f.authorizeWith(t, cookie, "web", "scope", "openid profile offline_access")
	res := f.exchange(t, "acme", "web", f.secrets["acme/web"], codeForm(code))
	if res.status != http.StatusOK || res.body["token_type"] != "Bearer" || res.body["expires_in"] != float64(600) {
		t.Fatalf("%d %v", res.status, res.body)
	}
	if res.header.Get("Cache-Control") != "no-store" || res.header.Get("Pragma") != "no-cache" {
		t.Errorf("headers %v", res.header)
	}
	if res.body["scope"] != "openid profile offline_access" || res.body["refresh_token"] == nil || res.body["id_token"] == nil {
		t.Errorf("body %v", res.body)
	}
	claims := f.claims(t, "acme", res.body["access_token"].(string))
	if claims["iss"] != f.issuer || claims["sub"] != directory.UUIDString(f.ada.ID) || claims["aud"] != "web" || claims["client_id"] != "web" ||
		claims["scope"] != "openid profile offline_access" || claims["email"] != "ada@acme.com" || claims["name"] != "Ada" || claims["sid"] == nil {
		t.Errorf("claims %v", claims)
	}

	// The client session belongs to the single sign-on session and keeps its
	// auth time and scopes.
	var linked pgtype.UUID
	var scopes []string
	var authTime pgtype.Timestamptz
	err := f.pool.QueryRow(context.Background(),
		"SELECT sso_session_id, scopes, auth_time FROM sessions WHERE tenant_id = 'acme' AND id = $1::uuid", claims["sid"]).Scan(&linked, &scopes, &authTime)
	if err != nil {
		t.Fatal(err)
	}
	if linked != sso.ID || !slices.Equal(scopes, []string{"openid", "profile", "offline_access"}) || !authTime.Time.Equal(sso.AuthTime) {
		t.Errorf("session sso %v scopes %v auth_time %v", linked, scopes, authTime.Time)
	}

	// The refresh token works, and the scope stays.
	refreshed := f.exchange(t, "acme", "web", f.secrets["acme/web"], url.Values{"grant_type": {"refresh_token"}, "refresh_token": {res.body["refresh_token"].(string)}})
	if refreshed.status != http.StatusOK || refreshed.body["refresh_token"] == nil {
		t.Fatalf("refresh: %d %v", refreshed.status, refreshed.body)
	}
	if got := f.claims(t, "acme", refreshed.body["access_token"].(string)); got["scope"] != "openid profile offline_access" || got["sid"] != claims["sid"] {
		t.Errorf("refreshed claims %v", got)
	}

	// Without offline_access there is no refresh token.
	code = f.authorizeWith(t, cookie, "web", "scope", "openid email")
	res = f.exchange(t, "acme", "web", f.secrets["acme/web"], codeForm(code))
	if res.status != http.StatusOK || res.body["refresh_token"] != nil || res.body["scope"] != "openid email" {
		t.Errorf("no offline_access: %d %v", res.status, res.body)
	}

	// A public client needs no secret and has the same flow, with a refresh token.
	code = f.authorizeWith(t, cookie, "app")
	res = f.exchange(t, "acme", "app", "", codeForm(code, "redirect_uri", "https://app2.example.com/cb"))
	if res.status != http.StatusOK || res.body["refresh_token"] == nil {
		t.Fatalf("public client: %d %v", res.status, res.body)
	}
	refreshed = f.exchange(t, "acme", "app", "", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {res.body["refresh_token"].(string)}})
	if refreshed.status != http.StatusOK || refreshed.body["refresh_token"] == nil {
		t.Errorf("public refresh: %d %v", refreshed.status, refreshed.body)
	}
	// The refresh token of another client does not work for this one.
	other := f.exchange(t, "acme", "web", f.secrets["acme/web"], url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshed.body["refresh_token"].(string)}})
	wantGrantError(t, other, http.StatusBadRequest, "invalid_grant")

	// A public client without refresh_token gets none, with or without offline_access.
	code = f.authorizeWith(t, cookie, "spa")
	res = f.exchange(t, "acme", "spa", "", codeForm(code, "redirect_uri", "https://spa.example.com/cb"))
	if res.status != http.StatusOK || res.body["refresh_token"] != nil || res.body["scope"] != "openid profile" {
		t.Errorf("spa: %d %v", res.status, res.body)
	}
}

func TestCodeGrantPKCE(t *testing.T) {
	f := newAuthFixture(t)
	cookie, _ := f.session(t, "acme", f.ada)
	secret := f.secrets["acme/web"]
	for name, c := range map[string]struct {
		extra []string
		ok    bool
	}{
		"right verifier":              {nil, true},
		"no verifier":                 {[]string{"code_verifier", "-"}, false},
		"empty verifier":              {[]string{"code_verifier", ""}, false},
		"wrong verifier":              {[]string{"code_verifier", "another-verifier-of-at-least-43-characters-012"}, false},
		"the challenge as verifier":   {[]string{"code_verifier", pkce}, false},
		"too short":                   {[]string{"code_verifier", "short"}, false},
		"too long":                    {[]string{"code_verifier", strings.Repeat("a", 129)}, false},
		"character outside the set":   {[]string{"code_verifier", verifier + "!"}, false},
		"verifier with a space":       {[]string{"code_verifier", verifier + " "}, false},
		"verifier in another case":    {[]string{"code_verifier", strings.ToUpper(verifier)}, false},
		"verifier with trailing null": {[]string{"code_verifier", verifier + "\x00"}, false},
	} {
		code := f.authorizeWith(t, cookie, "web")
		res := f.exchange(t, "acme", "web", secret, codeForm(code, c.extra...))
		if c.ok != (res.status == http.StatusOK) {
			t.Errorf("%s: %d %v", name, res.status, res.body)
			continue
		}
		if !c.ok {
			wantGrantError(t, res, http.StatusBadRequest, "invalid_grant")
			// A wrong verifier burns the code: the right one does not work any more.
			retry := f.exchange(t, "acme", "web", secret, codeForm(code))
			wantGrantError(t, retry, http.StatusBadRequest, "invalid_grant")
		}
	}

	// A request without a challenge works only without a verifier, for a
	// confidential client. A verifier then is a downgrade attempt.
	code := f.authorizeWith(t, cookie, "web", "code_challenge", "-", "code_challenge_method", "-")
	wantGrantError(t, f.exchange(t, "acme", "web", secret, codeForm(code)), http.StatusBadRequest, "invalid_grant")
	code = f.authorizeWith(t, cookie, "web", "code_challenge", "-", "code_challenge_method", "-")
	if res := f.exchange(t, "acme", "web", secret, codeForm(code, "code_verifier", "-")); res.status != http.StatusOK {
		t.Errorf("no challenge, no verifier: %d %v", res.status, res.body)
	}

	// A client that has become public since the code was made cannot use a code
	// without a challenge.
	code = f.authorizeWith(t, cookie, "web", "code_challenge", "-", "code_challenge_method", "-")
	if _, err := f.pool.Exec(context.Background(), "DELETE FROM client_secrets WHERE tenant_id = 'acme' AND client_id = 'web'"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(context.Background(), "UPDATE clients SET public = true WHERE tenant_id = 'acme' AND id = 'web'"); err != nil {
		t.Fatal(err)
	}
	wantGrantError(t, f.exchange(t, "acme", "web", "", codeForm(code, "code_verifier", "-")), http.StatusBadRequest, "invalid_grant")
}

func TestCodeGrantBinding(t *testing.T) {
	f := newAuthFixture(t)
	cookie, _ := f.session(t, "acme", f.ada)
	web := f.secrets["acme/web"]
	for name, c := range map[string]struct {
		client, secret string
		form           func(code string) url.Values
		status         int
		error          string
	}{
		"wrong redirect URI":      {"web", web, func(code string) url.Values { return codeForm(code, "redirect_uri", callback+"?tab=1") }, 400, "invalid_grant"},
		"other redirect URI":      {"web", web, func(code string) url.Values { return codeForm(code, "redirect_uri", "https://evil.example.com/cb") }, 400, "invalid_grant"},
		"trailing slash":          {"web", web, func(code string) url.Values { return codeForm(code, "redirect_uri", callback+"/") }, 400, "invalid_grant"},
		"no redirect URI":         {"web", web, func(code string) url.Values { return codeForm(code, "redirect_uri", "-") }, 400, "invalid_request"},
		"no code":                 {"web", web, func(string) url.Values { return codeForm("") }, 400, "invalid_request"},
		"code of another client":  {"bare", f.secrets["acme/bare"], plainForm, 400, "invalid_grant"},
		"code of a public client": {"spa", "", func(code string) url.Values { return codeForm(code, "redirect_uri", "https://spa.example.com/cb") }, 400, "invalid_grant"},
		"garbage code":            {"web", web, func(string) url.Values { return codeForm("garbage") }, 400, "invalid_grant"},
		"wrong secret":            {"web", "not-the-secret", plainForm, 401, "invalid_client"},
		"client without grant":    {"worker", "", plainForm, 401, "invalid_client"},
	} {
		code := f.authorizeWith(t, cookie, "web")
		res := f.exchange(t, "acme", c.client, c.secret, c.form(code))
		if res.status != c.status || res.body["error"] != c.error || res.body["access_token"] != nil {
			t.Errorf("%s: %d %v", name, res.status, res.body)
		}
		if res.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control %q", name, res.header.Get("Cache-Control"))
		}
		// A request that was refused as a grant used the code up. One that did not
		// get as far as the code leaves it.
		again := f.exchange(t, "acme", "web", web, codeForm(code))
		if c.error == "invalid_grant" && name != "garbage code" && again.status != http.StatusBadRequest {
			t.Errorf("%s: the code still works: %d", name, again.status)
		}
		if c.status == 401 && again.status != http.StatusOK {
			t.Errorf("%s: a refused client used the code up: %d %v", name, again.status, again.body)
		}
	}

	// A confidential client needs its secret, and a public one must not send one.
	code := f.authorizeWith(t, cookie, "web")
	wantGrantError(t, f.exchange(t, "acme", "web", "", codeForm(code)), http.StatusUnauthorized, "invalid_client")
	code = f.authorizeWith(t, cookie, "spa")
	form := codeForm(code, "redirect_uri", "https://spa.example.com/cb")
	form.Set("client_secret", "something")
	wantGrantError(t, f.exchange(t, "acme", "spa", "", form), http.StatusUnauthorized, "invalid_client")
	wantGrantError(t, f.exchange(t, "acme", "spa", "any-secret", codeForm(code, "redirect_uri", "https://spa.example.com/cb")), http.StatusUnauthorized, "invalid_client")
	// An Authorization header does not make a public client.
	wantGrantError(t, f.exchange(t, "acme", "spa", "", codeForm(code, "redirect_uri", "https://spa.example.com/cb"),
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }), http.StatusUnauthorized, "invalid_client")
	// Assertions are not supported.
	form = codeForm(code, "redirect_uri", "https://spa.example.com/cb", "client_assertion", "a.b.c", "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	wantGrantError(t, f.exchange(t, "acme", "spa", "", form), http.StatusUnauthorized, "invalid_client")
	// A confidential client may not use the code of a public one without its secret
	// and an unknown client does not exist.
	wantGrantError(t, f.exchange(t, "acme", "ghost", "", codeForm(code)), http.StatusUnauthorized, "invalid_client")
	// The grant has to be held, a public client holds no client_credentials.
	wantGrantError(t, f.exchange(t, "acme", "spa", "", url.Values{"grant_type": {"client_credentials"}}), http.StatusBadRequest, "unauthorized_client")
	wantGrantError(t, f.exchange(t, "acme", "web", f.secrets["acme/web"], url.Values{"grant_type": {"password"}}), http.StatusBadRequest, "unsupported_grant_type")
}

func TestCodeGrantDisabledAndChangedClients(t *testing.T) {
	f := newAuthFixture(t)
	cookie, _ := f.session(t, "acme", f.ada)
	code := f.authorizeWith(t, cookie, "spa")
	if _, err := f.pool.Exec(context.Background(), "UPDATE clients SET disabled = true WHERE tenant_id = 'acme' AND id = 'spa'"); err != nil {
		t.Fatal(err)
	}
	wantGrantError(t, f.exchange(t, "acme", "spa", "", codeForm(code, "redirect_uri", "https://spa.example.com/cb")), http.StatusUnauthorized, "invalid_client")
	// A confidential client that lost the grant after the request.
	code = f.authorizeWith(t, cookie, "web")
	if _, err := f.pool.Exec(context.Background(), "UPDATE clients SET grants = '{refresh_token}' WHERE tenant_id = 'acme' AND id = 'web'"); err != nil {
		t.Fatal(err)
	}
	wantGrantError(t, f.exchange(t, "acme", "web", f.secrets["acme/web"], codeForm(code)), http.StatusBadRequest, "unauthorized_client")
}

func TestCodeGrantUserAndSessionChanges(t *testing.T) {
	f := newAuthFixture(t)
	web := f.secrets["acme/web"]
	// The user is suspended after the code was issued.
	cookie, _ := f.session(t, "acme", f.bob)
	code := f.authorizeWith(t, cookie, "web")
	if _, err := f.pool.Exec(context.Background(), "UPDATE users SET state = 'suspended' WHERE tenant_id = 'acme' AND id = $1", f.bob.ID); err != nil {
		t.Fatal(err)
	}
	wantGrantError(t, f.exchange(t, "acme", "web", web, codeForm(code)), http.StatusBadRequest, "invalid_grant")

	// The single sign-on session ended after the code was issued.
	cookie, s := f.session(t, "acme", f.ada)
	code = f.authorizeWith(t, cookie, "web")
	if _, err := f.pool.Exec(context.Background(), "UPDATE sso_sessions SET ended_at = now() WHERE tenant_id = 'acme' AND id = $1", s.ID); err != nil {
		t.Fatal(err)
	}
	wantGrantError(t, f.exchange(t, "acme", "web", web, codeForm(code)), http.StatusBadRequest, "invalid_grant")
	var n int
	if err := f.pool.QueryRow(context.Background(), "SELECT count(*) FROM sessions WHERE tenant_id = 'acme' AND sso_session_id = $1", s.ID).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d client sessions of an ended sign-in, %v", n, err)
	}
}

func TestCodeGrantConcurrentUse(t *testing.T) {
	f := newAuthFixture(t)
	code := f.authorize(t, "web", "scope", "openid offline_access")
	const callers = 12
	var wg sync.WaitGroup
	results := make([]tokenReply, callers)
	for i := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = f.exchange(t, "acme", "web", f.secrets["acme/web"], codeForm(code))
		}()
	}
	wg.Wait()
	var winners []tokenReply
	for _, r := range results {
		if r.status == http.StatusOK {
			winners = append(winners, r)
		} else if r.body["error"] != "invalid_grant" {
			t.Errorf("loser: %d %v", r.status, r.body)
		}
	}
	// None gets tokens if a reuse came before the first use recorded its session.
	if len(winners) > 1 {
		t.Fatalf("%d requests got tokens, want at most 1", len(winners))
	}
	// No second session exists, whichever way the losers ran.
	var n int
	if err := f.pool.QueryRow(context.Background(), "SELECT count(*) FROM sessions WHERE tenant_id = 'acme' AND client_id = 'web'").Scan(&n); err != nil || n != 1 {
		t.Errorf("%d sessions, %v", n, err)
	}
}

func TestCodeReuseEndsTheSession(t *testing.T) {
	f := newAuthFixture(t)
	web := f.secrets["acme/web"]
	code := f.authorize(t, "web", "scope", "openid offline_access")
	first := f.exchange(t, "acme", "web", web, codeForm(code))
	if first.status != http.StatusOK {
		t.Fatalf("%d %v", first.status, first.body)
	}
	sid := f.claims(t, "acme", first.body["access_token"].(string))["sid"].(string)
	refresh := first.body["refresh_token"].(string)
	if f.sessionEnded(t, sid) {
		t.Fatal("the session ended before the reuse")
	}

	// A second use is refused, ends the session and stops its refresh token. It
	// is the same for a stranger with the code and for a wrong verifier.
	second := f.exchange(t, "acme", "web", web, codeForm(code, "code_verifier", "-"))
	wantGrantError(t, second, http.StatusBadRequest, "invalid_grant")
	if !f.sessionEnded(t, sid) {
		t.Error("the session is still open after the reuse")
	}
	wantGrantError(t, f.exchange(t, "acme", "web", web, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}), http.StatusBadRequest, "invalid_grant")

	events := f.auditActions(t, "acme", "authorization.code_reuse_detect")
	if len(events) != 1 || events[0].Outcome != audit.Failure || events[0].Target.Type != "session" || events[0].Target.ID != sid ||
		events[0].Actor.Type != audit.Client || events[0].Actor.ID != "web" || events[0].Details["user"] != directory.UUIDString(f.ada.ID) {
		t.Errorf("events %+v", events)
	}
	raw, _ := json.Marshal(events)
	for _, secret := range []string{code, refresh, first.body["access_token"].(string), verifier, web} {
		if strings.Contains(string(raw), secret) || strings.Contains(f.logs.String(), secret) {
			t.Errorf("a secret is in the audit events or the log")
		}
	}

	// The other sessions of the user are not touched.
	cookie, _ := f.session(t, "acme", f.ada)
	other := f.exchange(t, "acme", "web", web, codeForm(f.authorizeWith(t, cookie, "web", "scope", "openid offline_access")))
	if other.status != http.StatusOK {
		t.Fatal(other.body)
	}
	wantGrantError(t, f.exchange(t, "acme", "web", web, codeForm(code)), http.StatusBadRequest, "invalid_grant")
	if f.sessionEnded(t, f.claims(t, "acme", other.body["access_token"].(string))["sid"].(string)) {
		t.Error("the reuse ended another session")
	}

	// A code that never worked has no session to end, and is still recorded.
	code = f.authorize(t, "web")
	wantGrantError(t, f.exchange(t, "acme", "web", web, codeForm(code, "code_verifier", "-")), http.StatusBadRequest, "invalid_grant")
	wantGrantError(t, f.exchange(t, "acme", "web", web, codeForm(code)), http.StatusBadRequest, "invalid_grant")
	events = f.auditActions(t, "acme", "authorization.code_reuse_detect")
	if len(events) != 3 || events[0].Target.Type != "client" {
		t.Errorf("events %+v", events)
	}
}

func TestCodeGrantTenantIsolation(t *testing.T) {
	f := newAuthFixture(t)
	code := f.authorize(t, "web")
	// The client of the same id in another tenant, with its own secret.
	res := f.exchange(t, "globex", "web", f.secrets["globex/web"], codeForm(code, "redirect_uri", "https://globex.example.com/cb"))
	wantGrantError(t, res, http.StatusBadRequest, "invalid_grant")
	// acme's secret does not work at globex, nor at a tenant that does not exist.
	wantGrantError(t, f.exchange(t, "globex", "web", f.secrets["acme/web"], codeForm(code)), http.StatusUnauthorized, "invalid_client")
	wantGrantError(t, f.exchange(t, "nobody", "web", f.secrets["acme/web"], codeForm(code)), http.StatusUnauthorized, "invalid_client")
	wantGrantError(t, f.exchange(t, "nobody", "spa", "", codeForm(code)), http.StatusUnauthorized, "invalid_client")
	// The other tenant did not use the code up, and a reuse there is not one here.
	if res := f.exchange(t, "acme", "web", f.secrets["acme/web"], codeForm(code)); res.status != http.StatusOK {
		t.Errorf("%d %v", res.status, res.body)
	}
	if n := len(f.auditActions(t, "globex", "authorization.code_reuse_detect")); n != 0 {
		t.Errorf("%d reuse events in the other tenant", n)
	}
	// The system realm has no code grant.
	req, _ := http.NewRequest(http.MethodPost, f.url+"/system/oauth/token", strings.NewReader(codeForm(code, "client_id", "worker").Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if res := send(t, req); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("system realm: %d %s", res.StatusCode, res.body)
	}
}

func TestTokenCORS(t *testing.T) {
	f := newAuthFixture(t)
	const origin = "https://spa.example.com"
	withOrigin := func(o string) func(*http.Request) { return func(r *http.Request) { r.Header.Set("Origin", o) } }
	spa := func(o string) tokenReply {
		code := f.authorize(t, "spa")
		return f.exchange(t, "acme", "spa", "", codeForm(code, "redirect_uri", "https://spa.example.com/cb"), withOrigin(o))
	}

	res := spa(origin)
	if res.status != http.StatusOK || res.header.Get("Access-Control-Allow-Origin") != origin || res.header.Get("Vary") != "Origin" ||
		res.header.Get("Access-Control-Allow-Credentials") != "" || res.header.Get("Cache-Control") != "no-store" {
		t.Errorf("allowed: %d %v", res.status, res.header)
	}
	if res.header.Get("Cross-Origin-Resource-Policy") != "cross-origin" {
		t.Errorf("allowed: Cross-Origin-Resource-Policy = %q", res.header.Get("Cross-Origin-Resource-Policy"))
	}
	// The error of the same client is readable by the page too.
	bad := f.exchange(t, "acme", "spa", "", codeForm("garbage", "redirect_uri", "https://spa.example.com/cb"), withOrigin(origin))
	if bad.status != http.StatusBadRequest || bad.header.Get("Access-Control-Allow-Origin") != origin {
		t.Errorf("error: %d %v", bad.status, bad.header)
	}
	// Other origins get an answer that the browser will not let the page read.
	for _, o := range []string{"https://evil.example.com", "https://spa.example.com:8443", "http://spa.example.com", "https://SPA.example.com.evil.com", "null", "https://app.example.com", "https://app2.example.com"} {
		res := spa(o)
		if res.header.Get("Access-Control-Allow-Origin") != "" || res.header.Get("Vary") != "Origin" {
			t.Errorf("origin %q: %v", o, res.header)
		}
	}
	// No Origin header, no CORS headers.
	code := f.authorize(t, "spa")
	plain := f.exchange(t, "acme", "spa", "", codeForm(code, "redirect_uri", "https://spa.example.com/cb"))
	if plain.header.Get("Access-Control-Allow-Origin") != "" || plain.header.Get("Vary") != "" {
		t.Errorf("no origin: %v", plain.header)
	}
	// A client whose authentication fails is unknown to the page: no headers.
	unknown := f.exchange(t, "acme", "ghost", "", codeForm("x"), withOrigin(origin))
	if unknown.status != http.StatusUnauthorized || unknown.header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("unknown client: %d %v", unknown.status, unknown.header)
	}
	// The origin of a client's redirect URI is not the origin of every client.
	code = f.authorize(t, "web")
	web := f.exchange(t, "acme", "web", f.secrets["acme/web"], codeForm(code), withOrigin(origin))
	if web.status != http.StatusOK || web.header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("web: %v", web.header)
	}

	preflight := func(tenant, o, method string) *http.Response {
		req, _ := http.NewRequest(http.MethodOptions, f.url+"/t/"+tenant+"/oauth/token", nil)
		if o != "" {
			req.Header.Set("Origin", o)
		}
		if method != "" {
			req.Header.Set("Access-Control-Request-Method", method)
		}
		req.Header.Set("Access-Control-Request-Headers", "content-type")
		return send(t, req).Response
	}
	ok := preflight("acme", origin, "POST")
	if ok.StatusCode != http.StatusNoContent || ok.Header.Get("Access-Control-Allow-Origin") != origin || ok.Header.Get("Access-Control-Allow-Methods") != "POST" ||
		ok.Header.Get("Access-Control-Allow-Headers") != "Content-Type" || ok.Header.Get("Access-Control-Max-Age") != "600" {
		t.Errorf("preflight: %d %v", ok.StatusCode, ok.Header)
	}
	for name, res := range map[string]*http.Response{
		"other origin":    preflight("acme", "https://evil.example.com", "POST"),
		"other tenant":    preflight("globex", origin, "POST"),
		"unknown tenant":  preflight("nobody", origin, "POST"),
		"other method":    preflight("acme", origin, "GET"),
		"no method":       preflight("acme", origin, ""),
		"no origin":       preflight("acme", "", "POST"),
		"null origin":     preflight("acme", "null", "POST"),
		"a disabled one":  preflight("acme", "https://off.example.com", "POST"),
		"origin of a URI": preflight("acme", "https://app.example.com/cb", "POST"),
	} {
		if res.StatusCode != http.StatusNoContent || res.Header.Get("Access-Control-Allow-Origin") != "" || res.Header.Get("Access-Control-Allow-Methods") != "" {
			t.Errorf("%s: %d %v", name, res.StatusCode, res.Header)
		}
	}
	// The origin of a client that is disabled, or has no code grant, is not allowed.
	if _, err := f.pool.Exec(context.Background(), "UPDATE clients SET disabled = true WHERE tenant_id = 'acme' AND id = 'spa'"); err != nil {
		t.Fatal(err)
	}
	if res := preflight("acme", origin, "POST"); res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("disabled client: %v", res.Header)
	}
	// The system realm has no preflight route.
	req, _ := http.NewRequest(http.MethodOptions, f.url+"/system/oauth/token", nil)
	if res := send(t, req); res.StatusCode == http.StatusNoContent {
		t.Errorf("system realm preflight: %d", res.StatusCode)
	}
}

func TestTokenCORSDatabaseFailure(t *testing.T) {
	f := newAuthFixture(t)
	f.pool.Close()
	req, _ := http.NewRequest(http.MethodOptions, f.url+"/t/acme/oauth/token", nil)
	req.Header.Set("Origin", "https://spa.example.com")
	req.Header.Set("Access-Control-Request-Method", "POST")
	if res := send(t, req); res.StatusCode != http.StatusInternalServerError || res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("%d %v", res.StatusCode, res.Header)
	}
}

func TestTokenRateLimits(t *testing.T) {
	f := newAuthFixture(t)
	from := func(ip string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("X-Forwarded-For", ip) }
	}
	// A wrong secret: the 30th attempt of an address in 5 minutes is the last that is looked at.
	var last tokenReply
	for i := range 31 {
		last = f.exchange(t, "acme", "web", "wrong-secret", url.Values{"grant_type": {"client_credentials"}}, from("203.0.113.9"))
		if i < 30 && last.status != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d %v", i, last.status, last.body)
		}
	}
	if last.status != http.StatusTooManyRequests || last.body["error"] != "too_many_attempts" || last.header.Get("Retry-After") == "" || last.header.Get("Cache-Control") != "no-store" {
		t.Errorf("over the limit: %d %v %v", last.status, last.body, last.header)
	}
	// Also with the right secret, but not another address.
	if res := f.exchange(t, "acme", "web", f.secrets["acme/web"], url.Values{"grant_type": {"client_credentials"}}, from("203.0.113.9")); res.status != http.StatusTooManyRequests {
		t.Errorf("right secret from the limited address: %d", res.status)
	}
	code := f.authorize(t, "web")
	if res := f.exchange(t, "acme", "web", f.secrets["acme/web"], codeForm(code), from("198.51.100.7")); res.status != http.StatusOK {
		t.Errorf("another address: %d %v", res.status, res.body)
	}
	// Right requests do not use up the limit of their address.
	for range 40 {
		code := f.authorize(t, "spa")
		if res := f.exchange(t, "acme", "spa", "", codeForm(code, "redirect_uri", "https://spa.example.com/cb"), from("198.51.100.8")); res.status != http.StatusOK {
			t.Fatalf("right request: %d %v", res.status, res.body)
		}
	}
	// Wrong codes of a public client count per address.
	for i := range 31 {
		last = f.exchange(t, "acme", "spa", "", codeForm("garbage", "redirect_uri", "https://spa.example.com/cb"), from("203.0.113.10"))
		if i < 30 && last.status != http.StatusBadRequest {
			t.Fatalf("code attempt %d: %d %v", i, last.status, last.body)
		}
	}
	if last.status != http.StatusTooManyRequests || last.header.Get("Retry-After") == "" {
		t.Errorf("code guessing: %d %v", last.status, last.body)
	}
	// The count is per client too: another client at the same address is not
	// affected by the address of the first, only by its own count.
	if res := f.exchange(t, "acme", "app", "", codeForm("garbage", "redirect_uri", "https://app2.example.com/cb"), from("203.0.113.10")); res.status != http.StatusTooManyRequests {
		t.Errorf("same address, other client: %d", res.status)
	}
}

func TestTokenClientLimitIsPerClient(t *testing.T) {
	f := newAuthFixture(t)
	// 100 wrong secrets of one client from many addresses lock the client for a
	// short time, and not another client.
	var last tokenReply
	for i := range 101 {
		ip := "198.51.100." + string(rune('0'+i%10)) + string(rune('0'+i/10%10))
		last = f.exchange(t, "acme", "bare", "wrong", url.Values{"grant_type": {"refresh_token"}}, func(r *http.Request) { r.Header.Set("X-Forwarded-For", ip) })
	}
	if last.status != http.StatusTooManyRequests {
		t.Errorf("the 101st attempt: %d %v", last.status, last.body)
	}
	if res := f.exchange(t, "acme", "web", f.secrets["acme/web"], url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}}); res.status != http.StatusBadRequest {
		t.Errorf("another client: %d %v", res.status, res.body)
	}
}

func TestDiscoveryNamesTheNoneMethod(t *testing.T) {
	f := newAuthFixture(t)
	methods := func(f *authFixture, tenant string) (int, []any) {
		t.Helper()
		res, err := http.Get(f.url + "/t/" + tenant + "/.well-known/openid-configuration")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		var doc map[string]any
		_ = json.NewDecoder(res.Body).Decode(&doc)
		got, _ := doc["token_endpoint_auth_methods_supported"].([]any)
		return res.StatusCode, got
	}
	if status, got := methods(f, "acme"); status != 200 || !slices.Contains(got, any("none")) {
		t.Errorf("acme has public clients: %d %v", status, got)
	}
	if status, got := methods(f, "globex"); status != 200 || slices.Contains(got, any("none")) {
		t.Errorf("globex has none: %d %v", status, got)
	}
	// A public client that is disabled, or cannot use the code grant, does not count.
	if _, err := f.pool.Exec(context.Background(), "UPDATE clients SET disabled = true WHERE tenant_id = 'acme' AND public"); err != nil {
		t.Fatal(err)
	}
	if _, got := methods(f, "acme"); slices.Contains(got, any("none")) {
		t.Errorf("only disabled public clients: %v", got)
	}
	f.pool.Close()
	if status, _ := methods(f, "acme"); status != http.StatusInternalServerError {
		t.Errorf("database down: %d", status)
	}
}

func TestLinkingACodeToItsSession(t *testing.T) {
	f := newAuthFixture(t)
	ctx := context.Background()
	_, s := f.session(t, "acme", f.ada)
	value, err := f.codes.Issue(ctx, "acme", oauth.Code{
		ClientID: "web", UserID: f.ada.ID, RedirectURI: callback, Scopes: []string{"openid"}, SSOSessionID: s.ID, AuthTime: s.AuthTime,
	})
	if err != nil {
		t.Fatal(err)
	}
	sid := s.ID // any session id will do for the store
	// A code that was not used cannot be linked, and neither can garbage.
	for name, v := range map[string]string{"unused": value, "garbage": "garbage"} {
		if err := f.codes.Link(ctx, "acme", v, sid); !errors.Is(err, oauth.ErrInvalidCode) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := f.codes.Redeem(ctx, "acme", value); err != nil {
		t.Fatal(err)
	}
	if err := f.codes.Link(ctx, "acme", value, pgtype.UUID{}); !errors.Is(err, oauth.ErrInvalidCode) {
		t.Errorf("no session: %v", err)
	}
	if err := f.codes.Link(ctx, "globex", value, sid); !errors.Is(err, oauth.ErrInvalidCode) {
		t.Errorf("other tenant: %v", err)
	}
	if err := f.codes.Link(ctx, "acme", value, sid); err != nil {
		t.Fatal(err)
	}
	// Once only.
	if err := f.codes.Link(ctx, "acme", value, sid); !errors.Is(err, oauth.ErrInvalidCode) {
		t.Errorf("second link: %v", err)
	}
	var reuse *oauth.ReuseError
	if _, err := f.codes.Redeem(ctx, "acme", value); !errors.As(err, &reuse) || reuse.Code.SessionID != sid {
		t.Errorf("reuse: %v", err)
	}
	f.pool.Close()
	if err := f.codes.Link(ctx, "acme", value, sid); err == nil || errors.Is(err, oauth.ErrInvalidCode) {
		t.Errorf("database down: %v", err)
	}
}

// A refresh may repeat the granted scope (RFC 6749 section 6), as relying
// parties do. Asking for another one is refused and uses nothing up.
func TestRefreshWithTheGrantedScope(t *testing.T) {
	f := newAuthFixture(t)
	web := f.secrets["acme/web"]
	token := f.signIn(t, "web", "openid offline_access").body["refresh_token"].(string)
	with := func(scope string) tokenReply {
		return f.exchange(t, "acme", "web", web, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "scope": {scope}})
	}
	for _, scope := range []string{"openid", "openid offline_access email", "openid profile", "openid openid"} {
		wantGrantError(t, with(scope), http.StatusBadRequest, "invalid_scope")
	}
	res := with("offline_access openid")
	if res.status != http.StatusOK || res.body["refresh_token"] == nil || res.body["refresh_token"] == token {
		t.Fatalf("%d %v", res.status, res.body)
	}
	if got := f.claims(t, "acme", res.body["access_token"].(string))["scope"]; got != "openid offline_access" {
		t.Errorf("scope %v", got)
	}
}
