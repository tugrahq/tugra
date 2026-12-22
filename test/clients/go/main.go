// A relying party written with coreos/go-oidc and golang.org/x/oauth2, for the
// client tests of Tugra (scripts/clients/libraries.py starts it and plays the
// browser). It prints "AUTH <url>" and reads "CALLBACK <url>" for the sign-in,
// prints "LOGOUT <url>" for the sign-out, and prints "ok <step>" for each check
// that passes. Any failure is a message on stderr and exit status 1.
//
// Environment: ISSUER, CLIENT_ID, CLIENT_SECRET (empty for a public client),
// AUTH_STYLE (basic, post or none), REDIRECT_URI, POST_LOGOUT_URI.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func ok(step string) { fmt.Println("ok", step) }

func run() error {
	ctx := context.Background()
	issuer := os.Getenv("ISSUER")
	redirect := os.Getenv("REDIRECT_URI")

	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return fmt.Errorf("discovery: %w", err)
	}
	var meta struct {
		EndSession string   `json:"end_session_endpoint"`
		Revocation string   `json:"revocation_endpoint"`
		Methods    []string `json:"code_challenge_methods_supported"`
	}
	if err := provider.Claims(&meta); err != nil {
		return err
	}
	if meta.EndSession == "" || meta.Revocation == "" || !slices.Contains(meta.Methods, "S256") {
		return fmt.Errorf("discovery lacks an endpoint: %+v", meta)
	}
	ok("discovery")

	endpoint := provider.Endpoint()
	switch os.Getenv("AUTH_STYLE") {
	case "basic":
		endpoint.AuthStyle = oauth2.AuthStyleInHeader
	case "post", "none":
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	conf := &oauth2.Config{
		ClientID:     os.Getenv("CLIENT_ID"),
		ClientSecret: os.Getenv("CLIENT_SECRET"),
		Endpoint:     endpoint,
		RedirectURL:  redirect,
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email", oidc.ScopeOfflineAccess},
	}

	verifier := oauth2.GenerateVerifier()
	state, nonce := oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	authURL := conf.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce))
	fmt.Println("AUTH", authURL)
	callback, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return err
	}
	callback = strings.TrimSpace(strings.TrimPrefix(callback, "CALLBACK "))
	u, err := url.Parse(callback)
	if err != nil {
		return err
	}
	if e := u.Query().Get("error"); e != "" {
		return fmt.Errorf("the authorization endpoint answered %s", e)
	}
	if u.Query().Get("state") != state {
		return fmt.Errorf("state does not come back")
	}
	if u.Query().Get("iss") != "" && u.Query().Get("iss") != issuer {
		return fmt.Errorf("iss %q", u.Query().Get("iss"))
	}
	ok("authorization response")

	token, err := conf.Exchange(ctx, u.Query().Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		return fmt.Errorf("code exchange (%s): %w", os.Getenv("AUTH_STYLE"), err)
	}
	rawID, _ := token.Extra("id_token").(string)
	idToken, err := provider.Verifier(&oidc.Config{ClientID: conf.ClientID}).Verify(ctx, rawID)
	if err != nil {
		return fmt.Errorf("ID token: %w", err)
	}
	if idToken.Nonce != nonce {
		return fmt.Errorf("nonce does not come back")
	}
	var claims struct {
		Name     string   `json:"name"`
		Username string   `json:"preferred_username"`
		Email    string   `json:"email"`
		Roles    []string `json:"roles"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return err
	}
	if claims.Username != "alice" || claims.Email != "alice@example.com" || claims.Name != "Alice" || !slices.Contains(claims.Roles, "lib-admin") {
		return fmt.Errorf("claims of the ID token: %+v", claims)
	}
	if token.RefreshToken == "" {
		return fmt.Errorf("no refresh token")
	}
	ok("code exchange with PKCE, ID token, nonce and claims")

	info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err != nil {
		return fmt.Errorf("userinfo: %w", err)
	}
	var infoClaims struct {
		Email string   `json:"email"`
		Roles []string `json:"roles"`
	}
	if err := info.Claims(&infoClaims); err != nil {
		return err
	}
	if info.Subject != idToken.Subject || infoClaims.Email != claims.Email || !slices.Contains(infoClaims.Roles, "lib-admin") {
		return fmt.Errorf("userinfo: %s %+v", info.Subject, infoClaims)
	}
	ok("userinfo")

	// Force a refresh: an expired access token makes the token source use it.
	expired := *token
	expired.Expiry = expired.Expiry.AddDate(0, 0, -1)
	renewed, err := conf.TokenSource(ctx, &expired).Token()
	if err != nil {
		return fmt.Errorf("refresh: %w", err)
	}
	if renewed.AccessToken == token.AccessToken || renewed.RefreshToken == "" || renewed.RefreshToken == token.RefreshToken {
		return fmt.Errorf("refresh did not rotate the tokens")
	}
	if _, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(renewed)); err != nil {
		return fmt.Errorf("userinfo after refresh: %w", err)
	}
	ok("refresh with rotation")

	if err := revoke(ctx, conf, meta.Revocation, renewed.RefreshToken); err != nil {
		return err
	}
	again := *renewed
	again.Expiry = again.Expiry.AddDate(0, 0, -1)
	if _, err := conf.TokenSource(ctx, &again).Token(); err == nil {
		return fmt.Errorf("a revoked refresh token still works")
	}
	ok("revocation")

	out := url.Values{"id_token_hint": {rawID}, "post_logout_redirect_uri": {os.Getenv("POST_LOGOUT_URI")}, "state": {"bye"}}
	fmt.Println("LOGOUT", meta.EndSession+"?"+out.Encode())
	ok("end session URL")
	return nil
}

// revoke calls the revocation endpoint (RFC 7009), which go-oidc and x/oauth2
// do not wrap.
func revoke(ctx context.Context, conf *oauth2.Config, endpoint, refreshToken string) error {
	form := url.Values{"token": {refreshToken}, "token_type_hint": {"refresh_token"}}
	if os.Getenv("AUTH_STYLE") != "basic" {
		form.Set("client_id", conf.ClientID)
		if conf.ClientSecret != "" {
			form.Set("client_secret", conf.ClientSecret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if os.Getenv("AUTH_STYLE") == "basic" {
		req.SetBasicAuth(url.QueryEscape(conf.ClientID), url.QueryEscape(conf.ClientSecret))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("revocation: %d %s", resp.StatusCode, json.RawMessage(body))
	}
	return nil
}
