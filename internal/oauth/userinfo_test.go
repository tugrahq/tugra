package oauth_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/pat"
	"github.com/tugrahq/tugra/internal/token"
)

// grant gives ada a role with a permission of the application and one of Tugra,
// a name, a username and metadata, and lists two metadata keys for tokens.
func (f *authFixture) grant(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(directory.CreatePermission(ctx, f.pool, "acme", "invoice:read"))
	must(directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "accountant", Permissions: []string{"invoice:read", "tugra:users:read"}}))
	must(directory.AssignRole(ctx, f.pool, "acme", f.ada.ID, "accountant"))
	_, err := f.pool.Exec(ctx, `UPDATE users SET metadata = '{"department": "finance", "salary": 100}' WHERE tenant_id = 'acme' AND id = $1`, f.ada.ID)
	must(err)
	settings := directory.DefaultSettings
	settings.TokenMetadataClaims = []string{"department", "missing"}
	must(directory.UpdateSettings(ctx, f.pool, "acme", settings))
}

// signIn runs the code flow for ada at the confidential client and returns the
// answer of the token endpoint.
func (f *authFixture) signIn(t *testing.T, client, scope string, extra ...string) tokenReply {
	t.Helper()
	cookie, _ := f.session(t, "acme", f.ada)
	return f.signInWith(t, cookie, client, scope, extra...)
}

func (f *authFixture) signInWith(t *testing.T, cookie *http.Cookie, client, scope string, extra ...string) tokenReply {
	t.Helper()
	q := valid("client_id", client, "scope", scope, "code_challenge", pkce, "code_challenge_method", "S256", "nonce", "n-0S6_WzA2Mj")
	if client == "api" {
		q.Set("redirect_uri", "https://api.example.com/cb")
	}
	for i := 0; i < len(extra); i += 2 {
		if extra[i+1] == "-" {
			q.Del(extra[i])
		} else {
			q.Set(extra[i], extra[i+1])
		}
	}
	code := codeOf(t, f.get(t, "acme", q, withCookie(cookie)))
	res := f.exchange(t, "acme", client, f.secrets["acme/"+client], codeForm(code, "redirect_uri", q.Get("redirect_uri")))
	if res.status != http.StatusOK {
		t.Fatalf("token endpoint: %d %v", res.status, res.body)
	}
	return res
}

type infoReply struct {
	status int
	header http.Header
	body   map[string]any
	raw    string
}

func (f *authFixture) userinfo(t *testing.T, tenant, method string, mods ...func(*http.Request)) infoReply {
	t.Helper()
	req, err := http.NewRequest(method, f.url+"/t/"+tenant+"/userinfo", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range mods {
		m(req)
	}
	res := send(t, req)
	out := infoReply{status: res.StatusCode, header: res.Header, raw: res.body}
	_ = json.Unmarshal([]byte(res.body), &out.body)
	return out
}

func bearer(token string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}

func wantInfoError(t *testing.T, res infoReply, status int, code string) {
	t.Helper()
	if res.status != status || res.body["error"] != code || len(res.body) != 1 {
		t.Fatalf("%d %s, want %d %s", res.status, res.raw, status, code)
	}
	if res.header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", res.header.Get("Cache-Control"))
	}
	challenge := res.header.Get("WWW-Authenticate")
	if status == http.StatusUnauthorized && challenge != `Bearer realm="tugra", error="invalid_token"` ||
		status == http.StatusForbidden && !strings.HasPrefix(challenge, `Bearer error="`+code+`"`) {
		t.Errorf("WWW-Authenticate %q", challenge)
	}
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

func TestIDTokenIsValidForAnOpenIDConnectClient(t *testing.T) {
	f := newAuthFixture(t)
	f.grant(t)
	cookie, sso := f.session(t, "acme", f.ada)
	res := f.signInWith(t, cookie, "web", "openid profile email offline_access")
	idToken, accessToken := res.body["id_token"].(string), res.body["access_token"].(string)

	// A standard relying party library checks signature, issuer, audience,
	// expiry, nonce and at_hash against the published keys.
	keySet := rp.NewRemoteKeySet(http.DefaultClient, f.url+"/t/acme/.well-known/jwks.json")
	verifier := rp.NewIDTokenVerifier(f.issuer, "web", keySet, rp.WithNonce(func(context.Context) string { return "n-0S6_WzA2Mj" }))
	verified, err := rp.VerifyTokens[*oidc.IDTokenClaims](context.Background(), accessToken, idToken, verifier)
	if err != nil {
		t.Fatalf("the library refuses the ID token: %v", err)
	}
	if verified.Subject != directory.UUIDString(f.ada.ID) || verified.Nonce != "n-0S6_WzA2Mj" || verified.AccessTokenHash != token.AccessTokenHash(accessToken) {
		t.Errorf("%+v", verified)
	}
	// Another nonce, another client, another issuer: refused.
	for name, v := range map[string]*rp.IDTokenVerifier{
		"nonce":  rp.NewIDTokenVerifier(f.issuer, "web", keySet, rp.WithNonce(func(context.Context) string { return "other" })),
		"client": rp.NewIDTokenVerifier(f.issuer, "spa", keySet),
		"issuer": rp.NewIDTokenVerifier(publicURL+"/t/globex", "web", keySet),
	} {
		if _, err := rp.VerifyIDToken[*oidc.IDTokenClaims](context.Background(), idToken, v); err == nil {
			t.Errorf("the library accepts a wrong %s", name)
		}
	}
	// at_hash binds the ID token to its access token.
	other := f.signInWith(t, cookie, "web", "openid")
	if _, err := rp.VerifyTokens[*oidc.IDTokenClaims](context.Background(), other.body["access_token"].(string), idToken, verifier); err == nil {
		t.Error("an ID token is accepted with another access token")
	}

	parsed, err := jwt.ParseSigned(idToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || parsed.Headers[0].ExtraHeaders[jose.HeaderType] != "JWT" || parsed.Headers[0].KeyID == "" {
		t.Fatalf("header %+v %v", parsed.Headers, err)
	}
	claims := claimsOf(t, idToken)
	want := map[string]any{
		"iss": f.issuer, "sub": directory.UUIDString(f.ada.ID), "aud": "web", "nonce": "n-0S6_WzA2Mj", "auth_time": float64(sso.AuthTime.Unix()),
		"sid": f.claims(t, "acme", accessToken)["sid"], "at_hash": token.AccessTokenHash(accessToken),
		"name": "Ada", "preferred_username": "ada", "roles": []any{"accountant"}, "permissions": []any{"invoice:read"},
		"metadata": map[string]any{"department": "finance"}, "email": "ada@acme.com", "email_verified": false,
		"amr": []any{"pwd"},
	}
	for k, v := range want {
		if !reflect.DeepEqual(claims[k], v) {
			t.Errorf("%s = %v, want %v", k, claims[k], v)
		}
	}
	for _, k := range []string{"acr", "azp", "scope", "client_id", "jti"} {
		if _, ok := claims[k]; ok {
			t.Errorf("the ID token has %s", k)
		}
	}
	if iat, exp := claims["iat"].(float64), claims["exp"].(float64); exp-iat != 600 || time.Since(time.Unix(int64(iat), 0)) > time.Minute {
		t.Errorf("iat %v exp %v", iat, exp)
	}
	// The access token is not an ID token and the ID token is not an access token.
	// The access token and the ID token say how the user signed in.
	if got := f.claims(t, "acme", accessToken); !reflect.DeepEqual(got["amr"], []any{"pwd"}) {
		t.Errorf("amr = %v", got["amr"])
	}
	if got := f.claims(t, "acme", accessToken); got["aud"] != "web" || got["metadata"] == nil {
		t.Errorf("access token %v", got)
	}

	// A refresh issues a new ID token (OpenID Connect Core 12.2): same issuer,
	// subject, audience, session and time of the sign-in, and no nonce.
	// An earlier sign-in, to tell auth_time apart from the time of the refresh.
	if _, err := f.pool.Exec(context.Background(), `UPDATE sessions SET auth_time = auth_time - interval '1 hour' WHERE id = $1`, claims["sid"]); err != nil {
		t.Fatal(err)
	}
	claims["auth_time"] = claims["auth_time"].(float64) - 3600
	refreshed := f.exchange(t, "acme", "web", f.secrets["acme/web"], url.Values{"grant_type": {"refresh_token"}, "refresh_token": {res.body["refresh_token"].(string)}})
	if refreshed.status != http.StatusOK || refreshed.body["id_token"] == nil {
		t.Fatalf("refresh: %d %v", refreshed.status, refreshed.body)
	}
	newAccess, newID := refreshed.body["access_token"].(string), refreshed.body["id_token"].(string)
	if _, err := rp.VerifyTokens[*oidc.IDTokenClaims](context.Background(), newAccess, newID,
		rp.NewIDTokenVerifier(f.issuer, "web", keySet, rp.WithNonce(func(context.Context) string { return "" }))); err != nil {
		t.Fatalf("the library refuses the ID token of the refresh: %v", err)
	}
	after := claimsOf(t, newID)
	for _, k := range []string{"iss", "sub", "aud", "sid", "auth_time", "email"} {
		if !reflect.DeepEqual(after[k], claims[k]) {
			t.Errorf("after a refresh %s = %v, want %v", k, after[k], claims[k])
		}
	}
	if _, ok := after["nonce"]; ok {
		t.Error("the ID token of a refresh has a nonce")
	}
}

func TestIDTokenClaimsFollowTheScopes(t *testing.T) {
	f := newAuthFixture(t)
	f.grant(t)
	profile := []string{"name", "preferred_username", "roles", "permissions", "metadata"}
	email := []string{"email", "email_verified"}
	for scope, claims := range map[string][]string{
		"openid":               nil,
		"openid profile":       profile,
		"openid email":         email,
		"openid profile email": append(slicesClone(profile), email...),
	} {
		res := f.signIn(t, "web", scope)
		got := claimsOf(t, res.body["id_token"].(string))
		for _, k := range append(slicesClone(profile), email...) {
			_, has := got[k]
			if want := contains(claims, k); has != want {
				t.Errorf("scope %q: claim %s present = %v", scope, k, has)
			}
		}
		if got["sub"] != directory.UUIDString(f.ada.ID) {
			t.Errorf("scope %q: sub %v", scope, got["sub"])
		}
		// Whatever the ID token holds, UserInfo holds the same.
		info := f.userinfo(t, "acme", http.MethodGet, bearer(res.body["access_token"].(string)))
		if info.status != http.StatusOK {
			t.Fatalf("scope %q: %d %s", scope, info.status, info.raw)
		}
		for _, k := range append(append([]string{"sub"}, profile...), email...) {
			if !reflect.DeepEqual(info.body[k], got[k]) {
				t.Errorf("scope %q: userinfo %s = %v, ID token %v", scope, k, info.body[k], got[k])
			}
		}
	}

	// A user without a name, a username or an email address, and no metadata
	// that the tenant lists, gets none of these claims, and no empty strings.
	bob := f.signInAs(t, f.bob, "openid profile email")
	got := claimsOf(t, bob.body["id_token"].(string))
	for _, k := range []string{"name", "preferred_username", "metadata"} {
		if v, ok := got[k]; ok {
			t.Errorf("bob has %s = %v", k, v)
		}
	}
	if got["email"] != "bob@acme.com" || got["roles"] == nil || got["permissions"] == nil {
		t.Errorf("bob %v", got)
	}
	// No nonce in the request, none in the token.
	noNonce := f.signIn(t, "web", "openid", "nonce", "-")
	if _, ok := claimsOf(t, noNonce.body["id_token"].(string))["nonce"]; ok {
		t.Error("nonce without a request")
	}
	// A user with no email address has no email claims.
	if _, err := f.pool.Exec(context.Background(), `UPDATE users SET email = NULL, username = 'bob' WHERE tenant_id = 'acme' AND id = $1`, f.bob.ID); err != nil {
		t.Fatal(err)
	}
	got = claimsOf(t, f.signInAs(t, f.bob, "openid profile email").body["id_token"].(string))
	if _, ok := got["email"]; ok || got["email_verified"] != nil || got["preferred_username"] != "bob" {
		t.Errorf("no email: %v", got)
	}
}

func (f *authFixture) signInAs(t *testing.T, user directory.User, scope string) tokenReply {
	t.Helper()
	cookie, _ := f.session(t, "acme", user)
	return f.signInWith(t, cookie, "web", scope)
}

func slicesClone(s []string) []string { return append([]string{}, s...) }

func contains(s []string, v string) bool {
	for _, e := range s {
		if e == v {
			return true
		}
	}
	return false
}

func TestUserInfo(t *testing.T) {
	f := newAuthFixture(t)
	f.grant(t)
	res := f.signIn(t, "web", "openid profile email")
	access := res.body["access_token"].(string)

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		info := f.userinfo(t, "acme", method, bearer(access))
		want := map[string]any{
			"sub": directory.UUIDString(f.ada.ID), "name": "Ada", "preferred_username": "ada", "roles": []any{"accountant"},
			"permissions": []any{"invoice:read"}, "metadata": map[string]any{"department": "finance"}, "email": "ada@acme.com", "email_verified": false,
		}
		if info.status != http.StatusOK || !reflect.DeepEqual(info.body, want) {
			t.Errorf("%s: %d %s", method, info.status, info.raw)
		}
		if info.header.Get("Cache-Control") != "no-store" || info.header.Get("Pragma") != "no-cache" || info.header.Get("Content-Type") != "application/json" {
			t.Errorf("%s headers %v", method, info.header)
		}
	}
	// The scheme name is not case sensitive.
	if info := f.userinfo(t, "acme", http.MethodGet, func(r *http.Request) { r.Header.Set("Authorization", "bearer "+access) }); info.status != http.StatusOK {
		t.Errorf("lower case scheme: %d", info.status)
	}
	// A POST can carry the token in the form (RFC 6750 section 2.2).
	form := func(values url.Values, header string) func(*http.Request) {
		return func(r *http.Request) {
			r.Body = nopCloser(strings.NewReader(values.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if header != "" {
				r.Header.Set("Authorization", header)
			}
		}
	}
	if info := f.userinfo(t, "acme", http.MethodPost, form(url.Values{"access_token": {access}}, "")); info.status != http.StatusOK || info.body["sub"] == nil {
		t.Errorf("token in the form: %d %s", info.status, info.raw)
	}
	wantInfoError(t, f.userinfo(t, "acme", http.MethodPost, form(url.Values{"access_token": {access}}, "Bearer "+access)), 400, "invalid_request")
	wantInfoError(t, f.userinfo(t, "acme", http.MethodPost, form(url.Values{"access_token": {access, access}}, "")), 400, "invalid_request")
	wantInfoError(t, f.userinfo(t, "acme", http.MethodPost, form(url.Values{"other": {"x"}}, "")), 401, "invalid_token")
	// Never in the URL, where it would end up in logs.
	req, _ := http.NewRequest(http.MethodGet, f.url+"/t/acme/userinfo?access_token="+access, nil)
	got := send(t, req)
	if got.StatusCode != http.StatusUnauthorized {
		t.Errorf("token in the query: %d", got.StatusCode)
	}

	// The audience of the client is its own setting, not only its id.
	api := f.signIn(t, "api", "openid email")
	if got := f.claims(t, "acme", api.body["access_token"].(string))["aud"]; got != "https://api.example.com" {
		t.Fatalf("aud %v", got)
	}
	if info := f.userinfo(t, "acme", http.MethodGet, bearer(api.body["access_token"].(string))); info.status != http.StatusOK || info.body["email"] != "ada@acme.com" || info.body["name"] != nil {
		t.Errorf("custom audience: %d %s", info.status, info.raw)
	}
	// The tenant, the client and the user are those of the token.
	if info := f.userinfo(t, "globex", http.MethodGet, bearer(access)); info.status != http.StatusUnauthorized {
		t.Errorf("another tenant: %d", info.status)
	}
	// Unknown tenant and the system realm have no endpoint that answers.
	for _, tenant := range []string{"nobody"} {
		if info := f.userinfo(t, tenant, http.MethodGet, bearer(access)); info.status != http.StatusUnauthorized {
			t.Errorf("%s: %d", tenant, info.status)
		}
	}
	req, _ = http.NewRequest(http.MethodGet, f.url+"/system/userinfo", nil)
	if got := send(t, req); got.StatusCode != http.StatusNotFound && got.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("system realm: %d", got.StatusCode)
	}
	// Other methods are not routed.
	if info := f.userinfo(t, "acme", http.MethodPut, bearer(access)); info.status != http.StatusMethodNotAllowed {
		t.Errorf("PUT: %d", info.status)
	}
	// What the user is now is read again: a changed name shows without a new token.
	if _, err := f.pool.Exec(context.Background(), `UPDATE users SET name = 'Ada L.' WHERE tenant_id = 'acme' AND id = $1`, f.ada.ID); err != nil {
		t.Fatal(err)
	}
	if info := f.userinfo(t, "acme", http.MethodGet, bearer(access)); info.body["name"] != "Ada L." {
		t.Errorf("name %v", info.body["name"])
	}
}

func TestRolesOnlyLeavesThePermissionsOutOfIDTokenAndUserInfo(t *testing.T) {
	f := newAuthFixture(t)
	f.grant(t)
	settings, err := directory.GetSettings(context.Background(), f.pool, "acme")
	if err != nil {
		t.Fatal(err)
	}
	settings.TokenClaims = directory.TokenClaimsRolesOnly
	if err := directory.UpdateSettings(context.Background(), f.pool, "acme", settings); err != nil {
		t.Fatal(err)
	}
	res := f.signIn(t, "web", "openid profile email offline_access")
	access := res.body["access_token"].(string)
	check := func(name string, c map[string]any) {
		t.Helper()
		if _, ok := c["permissions"]; ok || !reflect.DeepEqual(c["roles"], []any{"accountant"}) || c["name"] != "Ada" {
			t.Errorf("%s: %v", name, c)
		}
	}
	check("access token", f.claims(t, "acme", access))
	check("ID token", claimsOf(t, res.body["id_token"].(string)))
	info := f.userinfo(t, "acme", http.MethodGet, bearer(access))
	check("UserInfo", info.body)
	refreshed := f.exchange(t, "acme", "web", f.secrets["acme/web"], url.Values{"grant_type": {"refresh_token"}, "refresh_token": {res.body["refresh_token"].(string)}})
	if refreshed.status != http.StatusOK {
		t.Fatalf("refresh: %d %v", refreshed.status, refreshed.body)
	}
	check("refreshed access token", f.claims(t, "acme", refreshed.body["access_token"].(string)))
	check("refreshed ID token", claimsOf(t, refreshed.body["id_token"].(string)))
}

func TestUserInfoRefusesWhatIsNotASignIn(t *testing.T) {
	f := newAuthFixture(t)
	f.grant(t)
	ctx := context.Background()
	res := f.signIn(t, "web", "openid profile")
	access := res.body["access_token"].(string)
	sid := f.claims(t, "acme", access)["sid"].(string)
	issuer := token.NewIssuer(f.keys)
	forge := func(tenant string, a token.Access) string {
		t.Helper()
		out, err := issuer.Access(ctx, tenant, publicURL+"/t/"+tenant, a)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	ada := directory.UUIDString(f.ada.ID)

	// The same claims, signed by Tugra, show that the checks are the endpoint's.
	good := forge("acme", token.Access{Subject: ada, Audience: "web", ClientID: "web", SessionID: sid})
	if info := f.userinfo(t, "acme", http.MethodGet, bearer(good)); info.status != http.StatusOK {
		t.Fatalf("reference token: %d %s", info.status, info.raw)
	}
	worker := f.secrets["acme/worker"]
	machine := f.exchange(t, "acme", "worker", worker, url.Values{"grant_type": {"client_credentials"}})
	if machine.status != http.StatusOK {
		t.Fatalf("%d %v", machine.status, machine.body)
	}
	direct, err := f.sessions.Start(ctx, "acme", publicURL+"/t/acme", f.ada, directory.Client{ID: "web", Grants: []string{directory.GrantAuthorizationCode}}, "web")
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{
		"client credentials":      machine.body["access_token"].(string),
		"management audience":     forge("acme", token.Access{Subject: ada, Audience: directory.ManagementAudience, ClientID: "web", SessionID: sid}),
		"another client's":        forge("acme", token.Access{Subject: ada, Audience: "spa", ClientID: "web", SessionID: sid}),
		"client of the token":     forge("acme", token.Access{Subject: ada, Audience: "spa", ClientID: "spa", SessionID: sid}),
		"unknown client":          forge("acme", token.Access{Subject: ada, Audience: "ghost", ClientID: "ghost", SessionID: sid}),
		"disabled client":         forge("acme", token.Access{Subject: ada, Audience: "off", ClientID: "off", SessionID: sid}),
		"subject of another user": forge("acme", token.Access{Subject: directory.UUIDString(f.bob.ID), Audience: "web", ClientID: "web", SessionID: sid}),
		"subject is a client":     forge("acme", token.Access{Subject: "web", Audience: "web", ClientID: "web", SessionID: sid}),
		"no session":              forge("acme", token.Access{Subject: ada, Audience: "web", ClientID: "web"}),
		"unknown session":         forge("acme", token.Access{Subject: ada, Audience: "web", ClientID: "web", SessionID: "00000000-0000-4000-8000-000000000000"}),
		"session that is no id":   forge("acme", token.Access{Subject: ada, Audience: "web", ClientID: "web", SessionID: "x"}),
		"another tenant":          forge("globex", token.Access{Subject: ada, Audience: "web", ClientID: "web", SessionID: sid}),
		"not a token":             "garbage",
		"empty parts":             "..",
		"tampered":                good[:len(good)-4] + "AAAA",
		"signature removed":       good[:strings.LastIndex(good, ".")+1],
		"an ID token":             res.body["id_token"].(string),
		"an unsigned token":       algNone(t, map[string]any{"iss": f.issuer, "sub": ada, "aud": "web", "client_id": "web", "sid": sid, "exp": time.Now().Add(time.Hour).Unix()}),
		"expired":                 signed(t, f, "at+jwt", map[string]any{"iss": f.issuer, "sub": ada, "aud": "web", "client_id": "web", "sid": sid, "iat": time.Now().Add(-2 * time.Hour).Unix(), "exp": time.Now().Add(-time.Hour).Unix()}),
		"other issuer":            signed(t, f, "at+jwt", map[string]any{"iss": publicURL + "/t/globex", "sub": ada, "aud": "web", "client_id": "web", "sid": sid, "exp": time.Now().Add(time.Hour).Unix()}),
		"two audiences":           signed(t, f, "at+jwt", map[string]any{"iss": f.issuer, "sub": ada, "aud": []string{"web", "tugra"}, "client_id": "web", "sid": sid, "exp": time.Now().Add(time.Hour).Unix()}),
		"without expiry":          signed(t, f, "at+jwt", map[string]any{"iss": f.issuer, "sub": ada, "aud": "web", "client_id": "web", "sid": sid}),
		"another type":            signed(t, f, "JWT", map[string]any{"iss": f.issuer, "sub": ada, "aud": "web", "client_id": "web", "sid": sid, "exp": time.Now().Add(time.Hour).Unix()}),
	} {
		wantInfoError(t, f.userinfo(t, "acme", http.MethodGet, bearer(tok)), 401, "invalid_token")
		_ = name
	}
	// A token from the other tenant is no good in this one, and the other way round.
	wantInfoError(t, f.userinfo(t, "globex", http.MethodGet, bearer(good)), 401, "invalid_token")
	// A sign-in of the direct API has no scopes, so it is not an OpenID Connect sign-in.
	directAccess := forge("acme", token.Access{Subject: ada, Audience: "web", ClientID: "web", SessionID: f.sessionOf(t, direct.Access)})
	wantInfoError(t, f.userinfo(t, "acme", http.MethodGet, bearer(directAccess)), 403, "insufficient_scope")
	// A session without openid does not get UserInfo either, even with its token.
	if _, err := f.pool.Exec(ctx, `UPDATE sessions SET scopes = '{profile}' WHERE tenant_id = 'acme' AND id = $1::uuid`, sid); err != nil {
		t.Fatal(err)
	}
	wantInfoError(t, f.userinfo(t, "acme", http.MethodGet, bearer(good)), 403, "insufficient_scope")
	if _, err := f.pool.Exec(ctx, `UPDATE sessions SET scopes = '{openid,profile}' WHERE tenant_id = 'acme' AND id = $1::uuid`, sid); err != nil {
		t.Fatal(err)
	}

	// No token, or something else than a bearer token.
	wantInfoError(t, f.userinfo(t, "acme", http.MethodGet), 401, "invalid_token")
	for _, header := range []string{"", "Bearer", "Bearer ", "Basic " + access, access, "Bearer " + access + " x", "Bearer\t" + access, "Token " + access} {
		hdr := header
		wantInfoError(t, f.userinfo(t, "acme", http.MethodGet, func(r *http.Request) {
			if hdr != "" {
				r.Header.Set("Authorization", hdr)
			}
		}), 401, "invalid_token")
	}
}

func (f *authFixture) sessionOf(t *testing.T, access string) string {
	t.Helper()
	return claimsOf(t, access)["sid"].(string)
}

func TestUserInfoStopsWhenTheSignInEnds(t *testing.T) {
	ctx := context.Background()
	var f *authFixture
	for name, end := range map[string]func(t *testing.T, sid, ssoID string){
		"the session ends": func(t *testing.T, sid, _ string) {
			if _, err := f.pool.Exec(ctx, `UPDATE sessions SET ended_at = now() WHERE tenant_id = 'acme' AND id = $1::uuid`, sid); err != nil {
				t.Fatal(err)
			}
		},
		"the single sign-on session ends": func(t *testing.T, _, ssoID string) {
			if _, err := f.pool.Exec(ctx, `UPDATE sso_sessions SET ended_at = now() WHERE tenant_id = 'acme' AND id = $1::uuid`, ssoID); err != nil {
				t.Fatal(err)
			}
		},
		"the user is suspended": func(t *testing.T, _, _ string) {
			if _, err := f.pool.Exec(ctx, `UPDATE users SET state = 'suspended' WHERE tenant_id = 'acme' AND id = $1`, f.ada.ID); err != nil {
				t.Fatal(err)
			}
		},
		"the client is disabled": func(t *testing.T, _, _ string) {
			if _, err := f.pool.Exec(ctx, `UPDATE clients SET disabled = true WHERE tenant_id = 'acme' AND id = 'web'`); err != nil {
				t.Fatal(err)
			}
		},
		"the password is changed": func(t *testing.T, _, _ string) {
			if err := directory.SetPassword(ctx, f.pool, "acme", f.ada.ID, "a new password for ada"); err != nil {
				t.Fatal(err)
			}
		},
		"the user is deleted": func(t *testing.T, _, _ string) {
			if err := directory.SetState(ctx, f.pool, "acme", f.ada.ID, "deleted"); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f = newAuthFixture(t)
			f.grant(t)
			cookie, sso := f.session(t, "acme", f.ada)
			res := f.signInWith(t, cookie, "web", "openid profile")
			access := res.body["access_token"].(string)
			if info := f.userinfo(t, "acme", http.MethodGet, bearer(access)); info.status != http.StatusOK {
				t.Fatalf("before: %d %s", info.status, info.raw)
			}
			end(t, f.claims(t, "acme", access)["sid"].(string), directory.UUIDString(sso.ID))
			wantInfoError(t, f.userinfo(t, "acme", http.MethodGet, bearer(access)), 401, "invalid_token")
		})
	}
}

func TestUserInfoHidesFailures(t *testing.T) {
	f := newAuthFixture(t)
	res := f.signIn(t, "web", "openid")
	f.keysDown.Store(true)
	info := f.userinfo(t, "acme", http.MethodGet, bearer(res.body["access_token"].(string)))
	wantInfoError(t, info, 500, "server_error")
	if strings.Contains(info.raw, "down") || strings.Contains(f.logs.String(), "access_token") || strings.Contains(f.logs.String(), res.body["access_token"].(string)) {
		t.Errorf("%s", info.raw)
	}
	if !strings.Contains(f.logs.String(), "cannot read the signing keys") {
		t.Error("the failure is not logged")
	}
}

func TestUserInfoCORS(t *testing.T) {
	f := newAuthFixture(t)
	f.grant(t)
	res := f.signIn(t, "web", "openid")
	access := res.body["access_token"].(string)
	const origin = "https://app.example.com"
	withOrigin := func(o string) func(*http.Request) { return func(r *http.Request) { r.Header.Set("Origin", o) } }

	info := f.userinfo(t, "acme", http.MethodGet, bearer(access), withOrigin(origin))
	if info.status != http.StatusOK || info.header.Get("Access-Control-Allow-Origin") != origin || info.header.Get("Vary") != "Origin" ||
		info.header.Get("Access-Control-Allow-Credentials") != "" {
		t.Errorf("allowed: %d %v", info.status, info.header)
	}
	if info.header.Get("Cross-Origin-Resource-Policy") != "cross-origin" {
		t.Errorf("allowed: Cross-Origin-Resource-Policy = %q", info.header.Get("Cross-Origin-Resource-Policy"))
	}
	for _, o := range []string{"https://evil.example.com", "https://spa.example.com", "http://app.example.com", "null"} {
		info := f.userinfo(t, "acme", http.MethodGet, bearer(access), withOrigin(o))
		if info.status != http.StatusOK || info.header.Get("Access-Control-Allow-Origin") != "" || info.header.Get("Vary") != "Origin" {
			t.Errorf("origin %q: %v", o, info.header)
		}
	}
	// A request that does not name a client of the tenant gets no CORS headers.
	if bad := f.userinfo(t, "acme", http.MethodGet, bearer("garbage"), withOrigin(origin)); bad.header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("garbage token: %v", bad.header)
	}
	if plain := f.userinfo(t, "acme", http.MethodGet, bearer(access)); plain.header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("no origin: %v", plain.header)
	}

	preflight := func(tenant, o, method, headers string) *http.Response {
		req, _ := http.NewRequest(http.MethodOptions, f.url+"/t/"+tenant+"/userinfo", nil)
		req.Header.Set("Origin", o)
		req.Header.Set("Access-Control-Request-Method", method)
		req.Header.Set("Access-Control-Request-Headers", headers)
		return send(t, req).Response
	}
	for _, method := range []string{"GET", "POST"} {
		ok := preflight("acme", origin, method, "authorization")
		if ok.StatusCode != http.StatusNoContent || ok.Header.Get("Access-Control-Allow-Origin") != origin || ok.Header.Get("Access-Control-Allow-Methods") != "GET, POST" ||
			ok.Header.Get("Access-Control-Allow-Headers") != "Authorization, Content-Type" || ok.Header.Get("Access-Control-Max-Age") != "600" {
			t.Errorf("preflight %s: %d %v", method, ok.StatusCode, ok.Header)
		}
	}
	for name, got := range map[string]*http.Response{
		"other origin": preflight("acme", "https://evil.example.com", "GET", "authorization"),
		"other tenant": preflight("globex", origin, "GET", "authorization"),
		"other method": preflight("acme", origin, "DELETE", "authorization"),
	} {
		if got.StatusCode != http.StatusNoContent || got.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: %d %v", name, got.StatusCode, got.Header)
		}
	}
}

func TestPublicDocumentsAreReadableByTheClientsOrigins(t *testing.T) {
	f := newAuthFixture(t)
	const origin = "https://spa.example.com"
	fetch := func(path, o string) http.Header {
		req, _ := http.NewRequest(http.MethodGet, f.url+path, nil)
		if o != "" {
			req.Header.Set("Origin", o)
		}
		res := send(t, req)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, res.StatusCode)
		}
		return res.Header
	}
	for _, path := range []string{"/t/acme/.well-known/openid-configuration", "/t/acme/.well-known/jwks.json"} {
		h := fetch(path, origin)
		if h.Get("Access-Control-Allow-Origin") != origin || h.Get("Vary") != "Origin" || h.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s: %v", path, h)
		}
		for _, o := range []string{"https://evil.example.com", "https://spa.example.com:8443", "null", "https://off.example.com"} {
			if h := fetch(path, o); h.Get("Access-Control-Allow-Origin") != "" || h.Get("Vary") != "Origin" {
				t.Errorf("%s from %q: %v", path, o, h)
			}
		}
		if h := fetch(path, ""); h.Get("Access-Control-Allow-Origin") != "" || h.Get("Vary") != "Origin" {
			t.Errorf("%s without an origin: %v", path, h)
		}
		// The origin of a client of another tenant is no good here.
		if h := fetch(path, "https://globex.example.com"); h.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s from the other tenant's origin: %v", path, h)
		}
		// The system realm has no clients that sign users in.
		sys := strings.Replace(path, "/t/acme", "/system", 1)
		if h := fetch(sys, origin); h.Get("Access-Control-Allow-Origin") != "" || h.Get("Vary") != "" {
			t.Errorf("%s: %v", sys, h)
		}
	}
}

// signed signs claims with the key of acme, with the given type.
func signed(t *testing.T, f *authFixture, typ string, claims map[string]any) string {
	t.Helper()
	key, err := f.keys.Signing(context.Background(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key.Private, KeyID: key.ID}}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// unsigned is a token with alg none, which no verifier may accept.
func algNone(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none","typ":"at+jwt"}`)) + "." + enc(payload) + "."
}

func nopCloser(r io.Reader) io.ReadCloser { return io.NopCloser(r) }

// email_verified is the stored state, in the ID token and in UserInfo.
func TestEmailVerifiedClaimComesFromTheUser(t *testing.T) {
	f := newAuthFixture(t)
	f.grant(t)
	check := func(want bool) {
		t.Helper()
		res := f.signIn(t, "web", "openid email")
		if got := claimsOf(t, res.body["id_token"].(string))["email_verified"]; got != want {
			t.Errorf("ID token: email_verified = %v, want %v", got, want)
		}
		if got := f.userinfo(t, "acme", http.MethodGet, bearer(res.body["access_token"].(string))).body["email_verified"]; got != want {
			t.Errorf("UserInfo: email_verified = %v, want %v", got, want)
		}
	}
	check(false)
	if err := directory.MarkEmailVerified(context.Background(), f.pool, "acme", f.ada.ID); err != nil {
		t.Fatal(err)
	}
	check(true)
}

// personalToken makes a token of ada for the given scopes, as the directory
// does for the API, and turns the tenant setting on.
func (f *authFixture) personalToken(t *testing.T, scopes ...string) (text string, id string) {
	t.Helper()
	ctx := context.Background()
	settings := directory.DefaultSettings
	settings.TokenMetadataClaims = []string{"department"}
	settings.PersonalTokens = directory.PersonalTokensOn
	if err := directory.UpdateSettings(ctx, f.pool, "acme", settings); err != nil {
		t.Fatal(err)
	}
	id, secret, text := pat.Generate()
	if _, err := directory.CreatePersonalToken(ctx, f.pool, "acme", f.ada.ID, id, pat.Hash(secret), directory.NewPersonalToken{Name: "ci", Scopes: scopes}, time.Now()); err != nil {
		t.Fatal(err)
	}
	return text, id
}

func TestUserInfoTakesAPersonalAccessToken(t *testing.T) {
	f := newAuthFixture(t)
	f.grant(t)
	text, id := f.personalToken(t, "openid", "profile", "email")
	res := f.userinfo(t, "acme", http.MethodGet, bearer(text))
	if res.status != http.StatusOK || res.body["sub"] != directory.UUIDString(f.ada.ID) || res.body["email"] == nil {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if res.header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", res.header.Get("Cache-Control"))
	}
	// The scopes of the token choose the claims, as for a sign-in.
	narrow, _ := f.personalToken(t, "openid")
	if res := f.userinfo(t, "acme", http.MethodGet, bearer(narrow)); res.status != 200 || res.body["email"] != nil {
		t.Errorf("a token without the email scope gets %s", res.raw)
	}
	// Without openid it is no use here.
	plain, _ := f.personalToken(t, "tugra:users:read")
	wantInfoError(t, f.userinfo(t, "acme", http.MethodGet, bearer(plain)), http.StatusForbidden, "insufficient_scope")
	// Another tenant, a wrong secret and a token that is revoked are invalid.
	wantInfoError(t, f.userinfo(t, "globex", http.MethodGet, bearer(text)), http.StatusUnauthorized, "invalid_token")
	wrong := strings.TrimSuffix(text, text[len(text)-1:]) + map[bool]string{true: "b", false: "a"}[text[len(text)-1] == 'a']
	wantInfoError(t, f.userinfo(t, "acme", http.MethodGet, bearer(wrong)), http.StatusUnauthorized, "invalid_token")
	if err := directory.RevokePersonalToken(context.Background(), f.pool, "acme", f.ada.ID, id); err != nil {
		t.Fatal(err)
	}
	wantInfoError(t, f.userinfo(t, "acme", http.MethodGet, bearer(text)), http.StatusUnauthorized, "invalid_token")
	// A user who is not active is refused.
	again, _ := f.personalToken(t, "openid")
	if _, err := f.pool.Exec(context.Background(), `UPDATE users SET state = 'suspended' WHERE id = $1`, f.ada.ID); err != nil {
		t.Fatal(err)
	}
	wantInfoError(t, f.userinfo(t, "acme", http.MethodGet, bearer(again)), http.StatusUnauthorized, "invalid_token")
}

func TestPhoneClaimsFollowTheScope(t *testing.T) {
	f := newAuthFixture(t)
	ctx := context.Background()
	for _, sql := range []string{
		`UPDATE clients SET scopes = ARRAY['openid','profile','email','phone','offline_access'] WHERE tenant_id = 'acme' AND id = 'web'`,
		`INSERT INTO user_phones (tenant_id, user_id, phone) VALUES ('acme', '` + directory.UUIDString(f.ada.ID) + `', '+905551234567')`,
	} {
		if _, err := f.pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	phone := []string{"phone_number", "phone_number_verified"}
	check := func(scope string, verified any) {
		t.Helper()
		res := f.signIn(t, "web", scope)
		if res.status != http.StatusOK {
			t.Fatalf("%q: %d %v", scope, res.status, res.body)
		}
		got := claimsOf(t, res.body["id_token"].(string))
		info := f.userinfo(t, "acme", http.MethodGet, bearer(res.body["access_token"].(string)))
		if info.status != http.StatusOK {
			t.Fatalf("%q: userinfo %d %s", scope, info.status, info.raw)
		}
		for _, k := range phone {
			_, inID := got[k]
			_, inInfo := info.body[k]
			if want := verified != nil; inID != want || inInfo != want {
				t.Errorf("scope %q: %s in the ID token %v, in UserInfo %v, want %v", scope, k, inID, inInfo, want)
			}
		}
		if verified != nil && (got["phone_number"] != "+905551234567" || got["phone_number_verified"] != verified ||
			info.body["phone_number"] != got["phone_number"] || info.body["phone_number_verified"] != verified) {
			t.Errorf("scope %q: %v / %v", scope, got, info.body)
		}
		// The access token has no phone claim: it is for the API of an application.
		if _, ok := f.claims(t, "acme", res.body["access_token"].(string))["phone_number"]; ok {
			t.Errorf("scope %q: the access token holds the number", scope)
		}
	}
	check("openid profile email", nil)
	check("openid", nil)
	check("openid phone", false)
	if _, err := f.pool.Exec(ctx, `UPDATE user_phones SET verified = true, verified_at = now() WHERE tenant_id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	check("openid phone", true)
	check("openid profile email phone", true)
	// A user without a number gets no claims, and no empty ones.
	res := f.signInAs(t, f.bob, "openid phone")
	for _, k := range phone {
		if _, ok := claimsOf(t, res.body["id_token"].(string))[k]; ok {
			t.Errorf("bob has %s", k)
		}
	}
}
