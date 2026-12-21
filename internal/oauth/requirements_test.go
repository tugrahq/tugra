package oauth_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
)

// Tests of the security requirements in docs/decisions.md that no test of a
// feature states on its own.

func TestTokenResponsesAreNotStored(t *testing.T) {
	f := newAuthFixture(t)
	web := f.secrets["acme/web"]
	call := func(form url.Values) tokenReply { return f.exchange(t, "acme", "web", web, form) }
	signedIn := f.signIn(t, "web", "openid offline_access")
	refreshed := call(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {signedIn.body["refresh_token"].(string)}})
	answers := map[string]tokenReply{
		"code":               signedIn,
		"refresh":            refreshed,
		"client_credentials": f.exchange(t, "acme", "worker", f.secrets["acme/worker"], url.Values{"grant_type": {"client_credentials"}}),
		"unknown grant":      call(url.Values{"grant_type": {"password"}}),
		"wrong secret":       f.exchange(t, "acme", "web", "wrong", codeForm("x")),
		"revocation":         f.revoke(t, "acme", "web", web, url.Values{"token": {"unknown"}}),
	}
	for name, res := range answers {
		if res.header.Get("Cache-Control") != "no-store" || res.header.Get("Pragma") != "no-cache" {
			t.Errorf("%s (%d): headers %v", name, res.status, res.header)
		}
	}
	for _, name := range []string{"code", "refresh", "client_credentials"} {
		if res := answers[name]; res.status != http.StatusOK || res.body["access_token"] == nil {
			t.Errorf("%s: %d %v", name, res.status, res.body)
		}
	}
}

// The client "api" has an audience of its own, so its id and the audience of its
// access tokens differ.
func TestIDTokenAudienceIsTheClientOnly(t *testing.T) {
	f := newAuthFixture(t)
	res := f.signIn(t, "api", "openid")
	if got := claimsOf(t, res.body["id_token"].(string))["aud"]; got != "api" {
		t.Errorf("ID token audience %v", got)
	}
	if got := f.claims(t, "acme", res.body["access_token"].(string))["aud"]; got != "https://api.example.com" {
		t.Errorf("access token audience %v", got)
	}
}

// A session with offline_access outlives the browser's sign-in. Once that is
// purged, nothing but the sid of the hint leads a sign-out to the session.
func TestSignOutEndsTheSessionNamedBySid(t *testing.T) {
	f := newAuthFixture(t)
	web := f.secrets["acme/web"]
	first := f.signIn(t, "web", "openid offline_access").body
	second := f.signIn(t, "web", "openid offline_access").body
	if _, err := f.pool.Exec(context.Background(), `UPDATE sessions SET sso_session_id = NULL WHERE tenant_id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	f.logout(t, "acme", url.Values{"id_token_hint": {first["id_token"].(string)}})
	refresh := func(tokens map[string]any) tokenReply {
		return f.exchange(t, "acme", "web", web, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}})
	}
	wantGrantError(t, refresh(first), http.StatusBadRequest, "invalid_grant")
	if res := refresh(second); res.status != http.StatusOK {
		t.Errorf("the other session ended too: %d %v", res.status, res.body)
	}
}

// Both tenants have a client "web". Nothing that acme issued to its own works at
// globex, and using it there does not spoil it.
func TestNothingCrossesTenants(t *testing.T) {
	f := newAuthFixture(t)
	web, other := f.secrets["acme/web"], f.secrets["globex/web"]
	const theirs = "https://globex.example.com/cb"
	cookie, _ := f.session(t, "acme", f.ada)
	code := f.authorizeWith(t, cookie, "web")
	wantGrantError(t, f.exchange(t, "globex", "web", other, codeForm(code, "redirect_uri", theirs)), http.StatusBadRequest, "invalid_grant")

	tokens := f.signInWith(t, cookie, "web", "openid offline_access").body
	access, id, refresh := tokens["access_token"].(string), tokens["id_token"].(string), tokens["refresh_token"].(string)
	wantInfoError(t, f.userinfo(t, "globex", http.MethodGet, bearer(access)), http.StatusUnauthorized, "invalid_token")
	wantGrantError(t, f.exchange(t, "globex", "web", other, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}),
		http.StatusBadRequest, "invalid_grant")
	f.revoke(t, "globex", "web", other, url.Values{"token": {refresh}})

	// A browser that sends acme's cookie to globex is not signed in there, and an
	// ID token of acme is no hint.
	ask := valid("redirect_uri", theirs, "scope", "openid", "prompt", "none", "code_challenge", pkce, "code_challenge_method", "S256")
	wantErrorAt(t, f.get(t, "globex", ask, withCookie(cookie)), theirs, "login_required")
	ask.Set("id_token_hint", id)
	wantErrorAt(t, f.get(t, "globex", ask), theirs, "invalid_request")

	// All of it still works where it was issued.
	if res := f.exchange(t, "acme", "web", web, codeForm(code)); res.status != http.StatusOK {
		t.Errorf("code: %d %v", res.status, res.body)
	}
	if res := f.userinfo(t, "acme", http.MethodGet, bearer(access)); res.status != http.StatusOK {
		t.Errorf("access token: %d %s", res.status, res.raw)
	}
	if res := f.exchange(t, "acme", "web", web, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}); res.status != http.StatusOK {
		t.Errorf("refresh token: %d %v", res.status, res.body)
	}
}
