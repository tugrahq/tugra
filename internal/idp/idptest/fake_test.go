package idptest_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idp/idptest"
)

func TestManualApprovalAndControl(t *testing.T) {
	f := idptest.New(t)
	f.RegisterRedirect("https://app.example/cb")
	post := func(path, body string) *http.Response {
		resp, err := f.Client().Post(f.URL()+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp
	}
	if r := post("/control", `{"manual":true,"defects":["expired"],"users":{"google":{"Subject":"x","Email":"x@example.com","EmailVerified":true}},"rotate":true}`); r.StatusCode != 204 {
		t.Fatalf("control: %d", r.StatusCode)
	}
	if r := post("/control", `{`); r.StatusCode != 400 {
		t.Fatalf("bad control: %d", r.StatusCode)
	}
	p, _ := f.Registry().Provider("google")
	u := p.AuthURL(idp.AuthParams{ClientID: idptest.GoogleClientID, RedirectURI: "https://app.example/cb", State: "s", Nonce: "n"})
	resp, err := f.Client().Get(u)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(page), `value="approve"`) {
		t.Fatalf("no consent page: %s", page)
	}
	if _, err := f.Authorize(u); err == nil {
		t.Error("Authorize on the consent page must fail")
	}
	// Deny.
	pu, _ := url.Parse(u)
	form := pu.Query()
	form.Set("decision", "deny")
	c := *f.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err = c.PostForm(f.Endpoints("google").Authorization, form)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if loc := resp.Header.Get("Location"); !strings.Contains(loc, "error=access_denied") || !strings.Contains(loc, "state=s") {
		t.Fatalf("deny: %d %s", resp.StatusCode, loc)
	}
	// Approve.
	form.Set("decision", "approve")
	resp, err = c.PostForm(f.Endpoints("google").Authorization, form)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if loc := resp.Header.Get("Location"); !strings.Contains(loc, "code=") || strings.Contains(loc, "error=") {
		t.Fatalf("approve: %d %s", resp.StatusCode, loc)
	}
}

func TestAuthorizationRequestIsChecked(t *testing.T) {
	f := idptest.New(t)
	f.RegisterRedirect("https://app.example/cb")
	base := f.Endpoints("google").Authorization
	for name, q := range map[string]string{
		"unknown client":        "client_id=nope&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&state=s&nonce=n",
		"no state":              "client_id=" + idptest.GoogleClientID + "&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&nonce=n",
		"no nonce":              "client_id=" + idptest.GoogleClientID + "&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&state=s",
		"token response":        "client_id=" + idptest.GoogleClientID + "&response_type=token&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&state=s&nonce=n",
		"plain challenge":       "client_id=" + idptest.GoogleClientID + "&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&state=s&nonce=n&code_challenge=abc&code_challenge_method=plain",
		"unregistered redirect": "client_id=" + idptest.GoogleClientID + "&response_type=code&redirect_uri=https%3A%2F%2Fevil.example%2F&state=s&nonce=n",
		"form post":             "client_id=" + idptest.GoogleClientID + "&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&state=s&nonce=n&response_mode=form_post",
	} {
		if _, err := f.Authorize(base + "?" + q); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTokenEndpointRejectsBadRequests(t *testing.T) {
	f := idptest.New(t)
	for name, form := range map[string]url.Values{
		"wrong grant type": {"grant_type": {"password"}},
		"no client":        {"grant_type": {"authorization_code"}},
		"bad code":         {"grant_type": {"authorization_code"}, "client_id": {idptest.GoogleClientID}, "client_secret": {idptest.GoogleClientSecret}, "code": {"x"}},
	} {
		resp, err := f.Client().PostForm(f.Endpoints("google").Token, form)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode < 400 {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
	resp, _ := f.Client().Get(f.Endpoints("google").Token)
	_ = resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Errorf("GET token: %d", resp.StatusCode)
	}
}

func TestAppleSecretClaimsAreChecked(t *testing.T) {
	// A client secret of the wrong team is refused by the fake as invalid_client.
	f := idptest.New(t)
	f.RegisterRedirect("https://app.example/cb")
	cfg := f.Config("apple")
	cfg.TeamID = "OTHERTEAM1"
	p, _ := f.Registry().Provider("apple")
	cb, _ := f.Authorize(p.AuthURL(idp.AuthParams{ClientID: cfg.ClientID, RedirectURI: "https://app.example/cb", State: "s", Nonce: "n"}))
	if _, err := p.Exchange(t.Context(), cfg, cb.Values.Get("code"), "https://app.example/cb", "", "n"); err == nil {
		t.Fatal("secret of another team accepted")
	}
}

// A user set for a tenant signs in only through that tenant's redirect URI,
// so that tests in parallel, each in a tenant of its own, do not meet.
func TestUserOfATenantWinsForItsRedirectURI(t *testing.T) {
	f := idptest.New(t)
	acme, other := "https://app.example/t/acme/login/social/google/callback", "https://app.example/t/other/login/social/google/callback"
	f.RegisterRedirect(acme)
	f.RegisterRedirect(other)
	f.SetUser("google", idptest.User{Subject: "everyone", Email: "all@example.com", EmailVerified: true})
	f.SetUser("google/acme", idptest.User{Subject: "acme-person", Email: "acme@example.com", EmailVerified: true})
	p, _ := f.Registry().Provider("google")
	subject := func(redirect string) string {
		t.Helper()
		verifier := "v" + strings.Repeat("x", 50) // the request has no challenge, so any verifier does
		u := p.AuthURL(idp.AuthParams{ClientID: idptest.GoogleClientID, RedirectURI: redirect, State: "s", Nonce: "n"})
		cb, err := f.Authorize(u)
		if err != nil {
			t.Fatal(err)
		}
		claims, err := p.Exchange(t.Context(), f.Config("google"), cb.Values.Get("code"), redirect, verifier, "n")
		if err != nil {
			t.Fatal(err)
		}
		return claims.Subject
	}
	if got := subject(acme); got != "acme-person" {
		t.Errorf("acme: %s", got)
	}
	if got := subject(other); got != "everyone" {
		t.Errorf("other: %s", got)
	}
}

func TestControlGivesTheCredentialsTheFakeAccepts(t *testing.T) {
	f := idptest.New(t)
	resp, err := f.Client().Get(f.URL() + "/control")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var got struct {
		Google, Apple map[string]string
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Google["client_id"] != idptest.GoogleClientID || got.Google["client_secret"] != idptest.GoogleClientSecret ||
		got.Apple["team_id"] != idptest.AppleTeamID || !strings.Contains(got.Apple["private_key"], "BEGIN PRIVATE KEY") {
		t.Errorf("credentials: %v", got)
	}
}
