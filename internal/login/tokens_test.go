package login_test

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var newToken = regexp.MustCompile(`<code id="new-token">(tgt_pat_[a-z2-7]{16}_[a-z2-7]{52})</code>`)

func (f *fixture) personalTokens(t *testing.T, state string) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), `UPDATE tenants SET personal_access_tokens = $1 WHERE id = 'acme'`, state); err != nil {
		t.Fatal(err)
	}
}

func TestAccountPageMakesAndRevokesPersonalAccessTokens(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	// Off by default: no part of the page, and a form that is sent anyway does nothing.
	if page := f.homePage(t, cookie); strings.Contains(page.body, "Personal access tokens") {
		t.Fatalf("the page offers tokens while they are off:\n%s", page.body)
	}
	f.personalTokens(t, "on")
	page := f.homePage(t, cookie)
	if !strings.Contains(page.body, "Personal access tokens") || !strings.Contains(page.body, `name="token_scope" value="openid"`) {
		t.Fatalf("no token part:\n%s", page.body)
	}
	form := func(extra url.Values) url.Values {
		v := url.Values{"csrf": {csrfOf(t, f.homePage(t, cookie).body)}, "action": {"token_create"}, "password": {password}, "token_name": {"laptop"}, "token_scope": {"openid", "email"}}
		for k, e := range extra {
			v[k] = e
		}
		return v
	}
	// A wrong password makes nothing.
	if res := f.homePost(t, cookie, form(url.Values{"password": {"wrong password here"}})); res.StatusCode != http.StatusUnauthorized || newToken.MatchString(res.body) {
		t.Fatalf("wrong password: %d", res.StatusCode)
	}
	// A scope that the user does not hold, and a bad number of days, are refused.
	if res := f.homePost(t, cookie, form(url.Values{"token_scope": {"tugra:settings:write"}})); res.StatusCode != http.StatusBadRequest {
		t.Errorf("a scope that the user lacks: %d", res.StatusCode)
	}
	if res := f.homePost(t, cookie, form(url.Values{"token_days": {"many"}})); res.StatusCode != http.StatusBadRequest {
		t.Errorf("days: %d", res.StatusCode)
	}
	if res := f.homePost(t, cookie, form(url.Values{"token_days": {"9999"}})); res.StatusCode != http.StatusBadRequest {
		t.Errorf("more days than allowed: %d", res.StatusCode)
	}
	// A token is made and shown once.
	res := f.homePost(t, cookie, form(nil))
	m := newToken.FindStringSubmatch(res.body)
	if res.StatusCode != http.StatusOK || m == nil {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", res.Header.Get("Cache-Control"))
	}
	secret := m[1]
	again := f.homePage(t, cookie)
	if strings.Contains(again.body, secret) || strings.Contains(again.body, "new-token") || !strings.Contains(again.body, "laptop") || !strings.Contains(again.body, "never used") {
		t.Errorf("the second view shows the secret or lacks the row:\n%s", again.body)
	}
	var hash []byte
	id := strings.Split(secret, "_")[2]
	if err := f.pool.QueryRow(context.Background(), `SELECT secret_hash FROM personal_access_tokens WHERE id = $1`, id).Scan(&hash); err != nil || len(hash) != 32 {
		t.Fatalf("hash %x: %v", hash, err)
	}
	// Revoking needs the password too.
	revoke := func(pw string) response {
		return f.homePost(t, cookie, url.Values{"csrf": {csrfOf(t, f.homePage(t, cookie).body)}, "revoke_token": {id}, "password": {pw}})
	}
	if res := revoke("wrong password here"); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("revoke with a wrong password: %d", res.StatusCode)
	}
	if res := revoke(password); res.StatusCode != http.StatusOK || strings.Contains(res.body, "laptop") {
		t.Errorf("revoke: %d\n%s", res.StatusCode, res.body)
	}
	if res := revoke(password); res.StatusCode != http.StatusNotFound {
		t.Errorf("revoke again: %d", res.StatusCode)
	}
	// With the setting off again, a form that is sent anyway is refused.
	f.personalTokens(t, "off")
	if res := f.homePost(t, cookie, form(nil)); res.StatusCode == http.StatusOK || newToken.MatchString(res.body) {
		t.Errorf("a token was made while they are off: %d", res.StatusCode)
	}
}
