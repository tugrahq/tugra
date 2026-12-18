package oauth_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
)

// revoke posts form to the revocation endpoint of tenant. A secret is sent with
// HTTP Basic authentication, and a client without one sends its id in the form.
func (f *authFixture) revoke(t *testing.T, tenant, clientID, secret string, form url.Values, mods ...func(*http.Request)) tokenReply {
	t.Helper()
	if clientID != "" && secret == "" && form.Get("client_id") == "" {
		form.Set("client_id", clientID)
	}
	req, err := http.NewRequest(http.MethodPost, f.url+"/t/"+tenant+"/revoke", strings.NewReader(form.Encode()))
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
	if res.body != "" && out.body == nil {
		t.Fatalf("the body is not JSON: %q", res.body)
	}
	return out
}

func tokenForm(token string, extra ...string) url.Values {
	v := url.Values{"token": {token}}
	for i := 0; i < len(extra); i += 2 {
		v.Set(extra[i], extra[i+1])
	}
	return v
}

func (f *authFixture) refresh(t *testing.T, client, secret, refreshToken string) tokenReply {
	t.Helper()
	return f.exchange(t, "acme", client, secret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})
}

func wantRevoked(t *testing.T, res tokenReply) {
	t.Helper()
	if res.status != http.StatusOK || len(res.body) != 0 {
		t.Fatalf("revoke: %d %v", res.status, res.body)
	}
	if res.header.Get("Cache-Control") != "no-store" || res.header.Get("Pragma") != "no-cache" {
		t.Errorf("headers %v", res.header)
	}
}

func TestRevokeByTheOwner(t *testing.T) {
	f := newAuthFixture(t)
	web := f.secrets["acme/web"]
	cookie, _ := f.session(t, "acme", f.ada)
	code := f.authorizeWith(t, cookie, "web", "scope", "openid offline_access")
	res := f.exchange(t, "acme", "web", web, codeForm(code))
	access, refresh := res.body["access_token"].(string), res.body["refresh_token"].(string)
	sid := f.claims(t, "acme", access)["sid"].(string)
	// A second session of the user, which stays.
	other := f.signInWith(t, cookie, "web", "openid offline_access")

	wantRevoked(t, f.revoke(t, "acme", "web", web, tokenForm(refresh, "token_type_hint", "refresh_token")))

	wantGrantError(t, f.refresh(t, "web", web, refresh), http.StatusBadRequest, "invalid_grant")
	if !f.sessionEnded(t, sid) {
		t.Error("the session is still open")
	}
	if info := f.userinfo(t, "acme", http.MethodGet, bearer(access)); info.status != http.StatusUnauthorized {
		t.Errorf("UserInfo after the revocation: %d", info.status)
	}
	if got := f.refresh(t, "web", web, other.body["refresh_token"].(string)); got.status != http.StatusOK {
		t.Errorf("the other session: %d %v", got.status, got.body)
	}

	events := f.auditActions(t, "acme", "token.revoke")
	if len(events) != 1 || events[0].Outcome != audit.Success || events[0].Actor.Type != audit.Client || events[0].Actor.ID != "web" ||
		events[0].Target.Type != "session" || events[0].Target.ID != sid || events[0].Details["user"] != directory.UUIDString(f.ada.ID) ||
		events[0].Details["kind"] != "refresh_token" {
		t.Errorf("events %+v", events)
	}
	raw, _ := json.Marshal(events)
	for _, secret := range []string{refresh, access, web} {
		if strings.Contains(string(raw), secret) || strings.Contains(f.logs.String(), secret) {
			t.Error("a secret is in the audit events or the log")
		}
	}

	// Revoking again is answered the same, and records nothing new.
	wantRevoked(t, f.revoke(t, "acme", "web", web, tokenForm(refresh)))
	if got := f.auditActions(t, "acme", "token.revoke"); len(got) != 1 {
		t.Errorf("events after a repeat: %+v", got)
	}
}

func TestRevokeWorksWithEveryAuthenticationMethod(t *testing.T) {
	f := newAuthFixture(t)
	web := f.secrets["acme/web"]
	cookie, _ := f.session(t, "acme", f.ada)
	fresh := func(client string) string {
		return f.signInWith(t, cookie, client, "openid offline_access").body["refresh_token"].(string)
	}
	// The secret in the body.
	rt := fresh("web")
	wantRevoked(t, f.revoke(t, "acme", "", "", tokenForm(rt, "client_id", "web", "client_secret", web)))
	wantGrantError(t, f.refresh(t, "web", web, rt), http.StatusBadRequest, "invalid_grant")

	// A public client, with its id only.
	code := f.authorizeWith(t, cookie, "app")
	res := f.exchange(t, "acme", "app", "", codeForm(code, "redirect_uri", "https://app2.example.com/cb"))
	rt = res.body["refresh_token"].(string)
	wantRevoked(t, f.revoke(t, "acme", "app", "", tokenForm(rt)))
	wantGrantError(t, f.exchange(t, "acme", "app", "", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}), http.StatusBadRequest, "invalid_grant")
	if got := f.auditActions(t, "acme", "token.revoke"); len(got) != 2 || got[0].Actor.ID != "app" {
		t.Errorf("events %+v", got)
	}
}

func TestRevokeOfAUsedRefreshTokenEndsTheSession(t *testing.T) {
	f := newAuthFixture(t)
	web := f.secrets["acme/web"]
	res := f.signIn(t, "web", "openid offline_access")
	old := res.body["refresh_token"].(string)
	next := f.refresh(t, "web", web, old).body["refresh_token"].(string)
	// The old token was replaced already, and still names the session.
	wantRevoked(t, f.revoke(t, "acme", "web", web, tokenForm(old)))
	wantGrantError(t, f.refresh(t, "web", web, next), http.StatusBadRequest, "invalid_grant")
	if got := f.auditActions(t, "acme", "token.revoke"); len(got) != 1 {
		t.Errorf("events %+v", got)
	}
}

func TestRevokeGivesAnotherClientNothing(t *testing.T) {
	f := newAuthFixture(t)
	web := f.secrets["acme/web"]
	res := f.signIn(t, "web", "openid offline_access")
	refresh, access := res.body["refresh_token"].(string), res.body["access_token"].(string)
	sid := f.claims(t, "acme", access)["sid"].(string)

	// The answer for a token of someone else is the one for a token that does
	// not exist.
	unknown := f.revoke(t, "acme", "web2", f.secrets["acme/web2"], tokenForm("a-token-that-does-not-exist"))
	for name, got := range map[string]tokenReply{
		"another confidential client": f.revoke(t, "acme", "web2", f.secrets["acme/web2"], tokenForm(refresh)),
		"a public client":             f.revoke(t, "acme", "app", "", tokenForm(refresh)),
		"a machine client":            f.revoke(t, "acme", "worker", f.secrets["acme/worker"], tokenForm(refresh)),
		"another tenant":              f.revoke(t, "globex", "web", f.secrets["globex/web"], tokenForm(refresh)),
	} {
		wantRevoked(t, got)
		if got.status != unknown.status || len(got.body) != len(unknown.body) || got.header.Get("Content-Type") != unknown.header.Get("Content-Type") {
			t.Errorf("%s: the answer differs from that for an unknown token: %v", name, got)
		}
	}
	// Nothing happened: the token, the session and UserInfo work.
	if f.sessionEnded(t, sid) {
		t.Error("the session ended")
	}
	if got := f.refresh(t, "web", web, refresh); got.status != http.StatusOK {
		t.Errorf("refresh: %d %v", got.status, got.body)
	}
	if info := f.userinfo(t, "acme", http.MethodGet, bearer(access)); info.status != http.StatusOK {
		t.Errorf("UserInfo: %d", info.status)
	}
	// The attempts are recorded as failures of their client, without the token.
	events := f.auditActions(t, "acme", "token.revoke")
	if len(events) != 3 {
		t.Fatalf("events %+v", events)
	}
	for _, e := range events {
		if e.Outcome != audit.Failure || e.Actor.Type != audit.Client || e.Actor.ID == "web" {
			t.Errorf("event %+v", e)
		}
	}
	if got := f.auditActions(t, "globex", "token.revoke"); len(got) != 0 {
		t.Errorf("another tenant records nothing about a token it does not know: %+v", got)
	}
	raw, _ := json.Marshal(events)
	if strings.Contains(string(raw), refresh) || strings.Contains(f.logs.String(), refresh) {
		t.Error("the token is in the audit events or the log")
	}
}

func TestRevokeOfUnknownTokens(t *testing.T) {
	f := newAuthFixture(t)
	web := f.secrets["acme/web"]
	for _, token := range []string{"nothing", strings.Repeat("A", 43), strings.Repeat("x", 5000), "ünïcode", " "} {
		wantRevoked(t, f.revoke(t, "acme", "web", web, tokenForm(token)))
	}
	wantRevoked(t, f.revoke(t, "acme", "web", web, tokenForm("nothing", "token_type_hint", "refresh_token")))
	wantRevoked(t, f.revoke(t, "acme", "web", web, tokenForm("nothing", "token_type_hint", "something_else")))
	if got := f.auditActions(t, "acme", "token.revoke"); len(got) != 0 {
		t.Errorf("events %+v", got)
	}
	// A token of a session that ended already.
	res := f.signIn(t, "web", "openid offline_access")
	refresh := res.body["refresh_token"].(string)
	if _, err := f.pool.Exec(context.Background(), `UPDATE sessions SET ended_at = now() WHERE tenant_id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	wantRevoked(t, f.revoke(t, "acme", "web", web, tokenForm(refresh)))
	if got := f.auditActions(t, "acme", "token.revoke"); len(got) != 0 {
		t.Errorf("events %+v", got)
	}
}

func TestAnAccessTokenCannotBeRevoked(t *testing.T) {
	f := newAuthFixture(t)
	web := f.secrets["acme/web"]
	res := f.signIn(t, "web", "openid offline_access")
	access := res.body["access_token"].(string)
	for name, form := range map[string]url.Values{
		"with the hint":         tokenForm(access, "token_type_hint", "access_token"),
		"without a hint":        tokenForm(access),
		"a wrong hint":          tokenForm(access, "token_type_hint", "refresh_token"),
		"an ID token":           tokenForm(res.body["id_token"].(string)),
		"a made up JWT":         tokenForm("a.b.c"),
		"an unknown with hint":  tokenForm("nothing", "token_type_hint", "access_token"),
		"a refresh token hint ": tokenForm("a.b", "token_type_hint", "refresh_token"),
	} {
		got := f.revoke(t, "acme", "web", web, form)
		wantGrantError(t, got, http.StatusBadRequest, "unsupported_token_type")
		t.Log(name, got.body)
	}
	// Nothing ended.
	if info := f.userinfo(t, "acme", http.MethodGet, bearer(access)); info.status != http.StatusOK {
		t.Errorf("UserInfo: %d", info.status)
	}
	if got := f.refresh(t, "web", web, res.body["refresh_token"].(string)); got.status != http.StatusOK {
		t.Errorf("refresh: %d", got.status)
	}
	if got := f.auditActions(t, "acme", "token.revoke"); len(got) != 0 {
		t.Errorf("events %+v", got)
	}
}

func TestRevokeRefusesWhatIsNotAClient(t *testing.T) {
	f := newAuthFixture(t)
	web := f.secrets["acme/web"]
	res := f.signIn(t, "web", "openid offline_access")
	refresh := res.body["refresh_token"].(string)

	cases := map[string]struct {
		client, secret string
		form           url.Values
		mods           []func(*http.Request)
		status         int
		code           string
	}{
		"a wrong secret":                         {"web", "wrong", tokenForm(refresh), nil, 401, "invalid_client"},
		"another client secret":                  {"web", f.secrets["acme/web2"], tokenForm(refresh), nil, 401, "invalid_client"},
		"an unknown client":                      {"nobody", "", tokenForm(refresh), nil, 401, "invalid_client"},
		"a confidential client without a secret": {"web", "", tokenForm(refresh), nil, 401, "invalid_client"},
		"a disabled client":                      {"off", f.secrets["acme/off"], tokenForm(refresh), nil, 401, "invalid_client"},
		"no client":                              {"", "", tokenForm(refresh), nil, 400, "invalid_request"},
		"an assertion":                           {"web", "", tokenForm(refresh, "client_id", "web", "client_assertion", "x", "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"), nil, 401, "invalid_client"},
		"a public client with a header":          {"app", "x", tokenForm(refresh), nil, 401, "invalid_client"},
		"no token":                               {"web", web, url.Values{}, nil, 400, "invalid_request"},
		"an empty token":                         {"web", web, tokenForm(""), nil, 400, "invalid_request"},
	}
	for name, c := range cases {
		got := f.revoke(t, "acme", c.client, c.secret, c.form, c.mods...)
		if got.status != c.status || got.body["error"] != c.code || got.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %v %v", name, got.status, got.body, got.header)
		}
	}
	// A query string is refused, as at the token endpoint.
	req, _ := http.NewRequest(http.MethodPost, f.url+"/t/acme/revoke?token="+refresh, strings.NewReader(tokenForm(refresh).Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("web", web)
	if got := send(t, req); got.StatusCode != http.StatusBadRequest || strings.Contains(got.body, refresh) {
		t.Errorf("query: %d %s", got.StatusCode, got.body)
	}
	// Only POST, and no revocation endpoint for the system realm or an unknown tenant.
	if got := send(t, mustRequest(t, http.MethodGet, f.url+"/t/acme/revoke")); got.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", got.StatusCode)
	}
	if got := f.revoke(t, "nobody", "web", web, tokenForm(refresh)); got.status != http.StatusNotFound && got.status != http.StatusUnauthorized {
		t.Errorf("unknown tenant: %d", got.status)
	}
	// Nothing of this ended the session.
	if got := f.refresh(t, "web", web, refresh); got.status != http.StatusOK {
		t.Errorf("refresh: %d %v", got.status, got.body)
	}
}

func mustRequest(t *testing.T, method, target string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestRevokeIsRateLimited(t *testing.T) {
	f := newAuthFixture(t)
	from := func(ip string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("X-Forwarded-For", ip) }
	}
	// A public client is not counted at the token endpoint, so the revocation
	// counts it: an address is allowed 60 requests in 5 minutes.
	var last tokenReply
	for i := range 61 {
		last = f.revoke(t, "acme", "app", "", tokenForm("nothing"), from("203.0.113.9"))
		if i < 60 && last.status != http.StatusOK {
			t.Fatalf("request %d: %d %v", i, last.status, last.body)
		}
	}
	if last.status != http.StatusTooManyRequests || last.body["error"] != "too_many_attempts" || last.header.Get("Retry-After") == "" || last.header.Get("Cache-Control") != "no-store" {
		t.Errorf("over the limit: %d %v %v", last.status, last.body, last.header)
	}
	if res := f.revoke(t, "acme", "app", "", tokenForm("nothing"), from("198.51.100.7")); res.status != http.StatusOK {
		t.Errorf("another address: %d", res.status)
	}
	// The limit of the address is shared with confidential clients.
	if res := f.revoke(t, "acme", "web", f.secrets["acme/web"], tokenForm("nothing"), from("203.0.113.9")); res.status != http.StatusTooManyRequests {
		t.Errorf("confidential client from the same address: %d", res.status)
	}
	// And the client has its own limit over all addresses: 300 in 5 minutes.
	for i := range 301 {
		ip := fmt.Sprintf("10.%d.%d.1", i/200, i%200)
		last = f.revoke(t, "acme", "cli", "", tokenForm("nothing"), from(ip))
	}
	if last.status != http.StatusTooManyRequests {
		t.Errorf("the 301st request of a client: %d %v", last.status, last.body)
	}
	if res := f.revoke(t, "acme", "spa", "", tokenForm("nothing"), from("198.51.100.77")); res.status != http.StatusOK {
		t.Errorf("another client: %d", res.status)
	}
}

func TestRevokeCORS(t *testing.T) {
	f := newAuthFixture(t)
	withOrigin := func(o string) func(*http.Request) { return func(r *http.Request) { r.Header.Set("Origin", o) } }
	cookie, _ := f.session(t, "acme", f.ada)
	code := f.authorizeWith(t, cookie, "app")
	rt := f.exchange(t, "acme", "app", "", codeForm(code, "redirect_uri", "https://app2.example.com/cb")).body["refresh_token"].(string)

	got := f.revoke(t, "acme", "app", "", tokenForm(rt), withOrigin("https://app2.example.com"))
	if got.status != http.StatusOK || got.header.Get("Access-Control-Allow-Origin") != "https://app2.example.com" || got.header.Get("Vary") != "Origin" ||
		got.header.Get("Access-Control-Allow-Credentials") != "" {
		t.Errorf("allowed: %d %v", got.status, got.header)
	}
	for _, o := range []string{"https://evil.example.com", "https://spa.example.com", "null"} {
		got := f.revoke(t, "acme", "app", "", tokenForm("nothing"), withOrigin(o))
		if got.status != http.StatusOK || got.header.Get("Access-Control-Allow-Origin") != "" || got.header.Get("Vary") != "Origin" {
			t.Errorf("origin %q: %d %v", o, got.status, got.header)
		}
	}
	preflight := func(tenant, o, method string) *http.Response {
		req, _ := http.NewRequest(http.MethodOptions, f.url+"/t/"+tenant+"/revoke", nil)
		req.Header.Set("Origin", o)
		req.Header.Set("Access-Control-Request-Method", method)
		req.Header.Set("Access-Control-Request-Headers", "content-type")
		return send(t, req).Response
	}
	ok := preflight("acme", "https://app2.example.com", "POST")
	if ok.StatusCode != http.StatusNoContent || ok.Header.Get("Access-Control-Allow-Origin") != "https://app2.example.com" || ok.Header.Get("Access-Control-Allow-Methods") != "POST" {
		t.Errorf("preflight: %d %v", ok.StatusCode, ok.Header)
	}
	for name, res := range map[string]*http.Response{
		"other origin": preflight("acme", "https://evil.example.com", "POST"),
		"other tenant": preflight("globex", "https://app2.example.com", "POST"),
		"other method": preflight("acme", "https://app2.example.com", "GET"),
	} {
		if res.StatusCode != http.StatusNoContent || res.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: %d %v", name, res.StatusCode, res.Header)
		}
	}
}

func TestDiscoveryNamesTheRevocationEndpoint(t *testing.T) {
	f := newAuthFixture(t)
	for tenant, public := range map[string]bool{"acme": true, "globex": false, "system": false} {
		res, err := http.Get(f.url + "/t/" + tenant + "/.well-known/openid-configuration")
		if tenant == "system" {
			res, err = http.Get(f.url + "/system/.well-known/openid-configuration")
		}
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		_ = json.NewDecoder(res.Body).Decode(&doc)
		_ = res.Body.Close()
		methods, _ := doc["revocation_endpoint_auth_methods_supported"].([]any)
		hasNone := false
		for _, m := range methods {
			hasNone = hasNone || m == "none"
		}
		want := publicURL + "/t/" + tenant + "/revoke"
		if tenant == "system" {
			want = publicURL + "/system/revoke"
		}
		if doc["revocation_endpoint"] != want || len(methods) < 2 || hasNone != public {
			t.Errorf("%s: %v %v", tenant, doc["revocation_endpoint"], methods)
		}
	}
}

func TestRevokeFailsWithoutTheDatabase(t *testing.T) {
	f := newAuthFixture(t)
	res := f.signIn(t, "web", "openid offline_access")
	f.pool.Close()
	got := f.revoke(t, "acme", "web", f.secrets["acme/web"], tokenForm(res.body["refresh_token"].(string)))
	if got.status != http.StatusInternalServerError || got.body["error"] != "server_error" || got.header.Get("Cache-Control") != "no-store" {
		t.Errorf("%d %v", got.status, got.body)
	}
}
