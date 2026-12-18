package directory

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestValidateRedirectURI(t *testing.T) {
	good := []string{
		"https://app.example.com/callback",
		"https://app.example.com",
		"https://app.example.com:8443/cb?x=1",
		"https://[2001:db8::1]/cb",
		"http://localhost/cb",
		"http://localhost:3000/cb",
		"http://127.0.0.1:8080/cb",
		"http://[::1]:9/cb",
		"http://127.0.0.2/cb",
	}
	for _, u := range good {
		if err := ValidateRedirectURI(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	bad := map[string]string{
		"empty":             "",
		"plain http":        "http://app.example.com/cb",
		"http look-alike":   "http://localhost.example.com/cb",
		"http private ip":   "http://192.168.1.1/cb",
		"custom scheme":     "com.example.app:/cb",
		"javascript":        "javascript:alert(1)",
		"relative":          "/callback",
		"no scheme":         "app.example.com/cb",
		"upper case scheme": "HTTPS://app.example.com/cb",
		"fragment":          "https://app.example.com/cb#x",
		"empty fragment":    "https://app.example.com/cb#",
		"wildcard host":     "https://*.example.com/cb",
		"wildcard path":     "https://app.example.com/*",
		"user info":         "https://user@app.example.com/cb",
		"no host":           "https:///cb",
		"opaque":            "https:app.example.com",
		"space":             "https://app.example.com/a b",
		"newline":           "https://app.example.com/a\nb",
		"tab":               "https://app.example.com/a\tb",
		"backslash":         "https://app.example.com\\@evil.example/cb",
		"non-ASCII host":    "https://app.exаmple.com/cb",
		"bad port":          "https://app.example.com:99999999/cb",
		"bad escape":        "https://app.example.com/%zz",
		"too long":          "https://app.example.com/" + strings.Repeat("a", maxURI),
	}
	for name, u := range bad {
		if err := ValidateRedirectURI(u); err == nil {
			t.Errorf("%s: %q is accepted", name, u)
		}
	}
	err := ValidateRedirectURI("https://app.example.com/" + strings.Repeat("a", 500) + "#")
	if err == nil || len(err.Error()) > 200 {
		t.Errorf("a refused value is clipped in the error: %v", err)
	}
}

func TestRedirectURIAllowed(t *testing.T) {
	registered := []string{
		"https://app.example.com/callback",
		"http://127.0.0.1/native",
		"http://localhost:5000/other?x=1",
	}
	for requested, want := range map[string]bool{
		"https://app.example.com/callback":     true,
		"https://app.example.com/callback/":    false,
		"https://app.example.com/callbac":      false,
		"https://app.example.com/callback?x=1": false,
		"https://APP.example.com/callback":     false,
		"https://app.example.com:443/callback": false,
		"http://app.example.com/callback":      false,
		"https://app.example.com.evil.com/":    false,
		"http://127.0.0.1/native":              true,
		"http://127.0.0.1:53124/native":        true,
		"http://127.0.0.1:53124/native/x":      false,
		"http://127.0.0.1:53124/other":         false,
		"http://localhost/native":              false,
		"http://localhost:6000/other?x=1":      true,
		"http://localhost:6000/other?x=2":      false,
		"http://[::1]:53124/native":            false,
		"https://127.0.0.1:53124/native":       false,
		"http://127.0.0.1:53124/native#x":      false,
		"https://app.example.com/callback#x":   false,
		"http://127.0.0.1.evil.com:80/native":  false,
		"":                                     false,
		"http://user@127.0.0.1:53124/native":   false,
		"http://127.0.0.1:53124/native\\..\\x": false,
	} {
		if got := RedirectURIAllowed(registered, requested); got != want {
			t.Errorf("%q: got %v", requested, got)
		}
	}
	if RedirectURIAllowed(nil, "https://app.example.com/callback") {
		t.Error("nothing is registered")
	}
	// A registered URI that is not valid never matches, even if it is equal.
	if RedirectURIAllowed([]string{"http://app.example.com/cb"}, "http://app.example.com/cb") {
		t.Error("an invalid URI matched")
	}
}

func FuzzValidateRedirectURI(f *testing.F) {
	for _, s := range []string{
		"https://app.example.com/cb", "http://127.0.0.1:1/cb", "http://[::1]/", "", "https://", "https://a#", "https://*",
		"http://localhost@evil.example/", "https://a b", "com.example:/cb", "https://[::1", "https://a/%", "\x00",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		err := ValidateRedirectURI(s)
		if err != nil {
			if RedirectURIAllowed([]string{s}, s) {
				t.Fatalf("%q is refused but allowed", s)
			}
			return
		}
		// What is accepted is plain ASCII with no fragment, wildcard or user information.
		if u, perr := url.Parse(s); perr != nil || u.User != nil || u.Fragment != "" || len(s) > maxURI || strings.ContainsAny(s, "#*\\ ") {
			t.Fatalf("%q is accepted", s)
		}
		if !RedirectURIAllowed([]string{s}, s) {
			t.Fatalf("%q is valid but not allowed against itself", s)
		}
	})
}

func FuzzRedirectURIAllowed(f *testing.F) {
	f.Add("http://127.0.0.1/cb", "http://127.0.0.1:99/cb")
	f.Add("https://a.example/cb", "https://a.example/cb")
	f.Add("http://localhost/cb", "http://localhost.evil/cb")
	f.Fuzz(func(t *testing.T, registered, requested string) {
		if RedirectURIAllowed([]string{registered}, requested) && ValidateRedirectURI(requested) != nil {
			t.Fatalf("%q is allowed but not valid", requested)
		}
	})
}

func openid() Client {
	return Client{
		ID: "web", Grants: []string{GrantAuthorizationCode, GrantRefreshToken}, Public: true,
		RedirectURIs: []string{"https://app.example.com/cb"}, Scopes: []string{ScopeOpenID, ScopeProfile},
	}
}

func TestClientOpenIDSettingsAreChecked(t *testing.T) {
	pool, _, _ := tenants(t)
	many := make([]string, maxURIs+1)
	for i := range many {
		many[i] = "https://app.example.com/" + string(rune('a'+i))
	}
	for name, change := range map[string]func(*Client){
		"redirect uri http":     func(c *Client) { c.RedirectURIs = []string{"http://app.example.com/cb"} },
		"redirect uri fragment": func(c *Client) { c.RedirectURIs = []string{"https://app.example.com/cb#x"} },
		"redirect uri wildcard": func(c *Client) { c.RedirectURIs = []string{"https://*.example.com/cb"} },
		"too many redirects":    func(c *Client) { c.RedirectURIs = many },
		"post logout http":      func(c *Client) { c.PostLogoutRedirectURIs = []string{"http://app.example.com/"} },
		"too many post logouts": func(c *Client) { c.PostLogoutRedirectURIs = many },
		"unknown scope":         func(c *Client) { c.Scopes = []string{ScopeOpenID, "admin"} },
		"scopes without openid": func(c *Client) { c.Scopes = []string{ScopeProfile} },
		"offline without refresh": func(c *Client) {
			c.Scopes = []string{ScopeOpenID, ScopeOfflineAccess}
			c.Grants = []string{GrantAuthorizationCode}
		},
		"settings without grant": func(c *Client) { c.Grants = []string{GrantRefreshToken} },
		"login url alone":        func(c *Client) { c.LoginURL = "https://login.example.com/"; c.Public = false },
		"login client alone":     func(c *Client) { c.LoginClient = "login" },
		"login url http":         func(c *Client) { c.LoginURL, c.LoginClient = "http://login.example.com/", "login" },
		"login client itself":    func(c *Client) { c.LoginURL, c.LoginClient = "https://login.example.com/", "web" },
		"login client bad id":    func(c *Client) { c.LoginURL, c.LoginClient = "https://login.example.com/", "Bad Id" },
		"login client missing":   func(c *Client) { c.LoginURL, c.LoginClient = "https://login.example.com/", "nobody" },
	} {
		c := openid()
		change(&c)
		if err := CreateClient(ctx, pool, "acme", c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := CreateClient(ctx, pool, SystemTenant, openid()); !errors.Is(err, ErrInvalid) {
		t.Errorf("a system client with settings for OpenID Connect: %v", err)
	}
}

func TestClientOpenIDSettingsRoundTrip(t *testing.T) {
	pool, _, _ := tenants(t)
	backend(t, pool, "acme")
	c := openid()
	c.Public = false
	c.RedirectURIs = []string{"https://b.example.com/cb", "http://127.0.0.1/cb", "https://b.example.com/cb"}
	c.PostLogoutRedirectURIs = []string{"https://b.example.com/"}
	c.Scopes = []string{ScopeProfile, ScopeOpenID, ScopeOfflineAccess, ScopeOpenID}
	c.LoginURL, c.LoginClient = "https://login.example.com/start?x=1", "backend"
	if err := CreateClient(ctx, pool, "acme", c); err != nil {
		t.Fatal(err)
	}
	got, err := GetClient(ctx, pool, "acme", "web")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.RedirectURIs, []string{"http://127.0.0.1/cb", "https://b.example.com/cb"}) ||
		!slices.Equal(got.PostLogoutRedirectURIs, c.PostLogoutRedirectURIs) ||
		!slices.Equal(got.Scopes, []string{ScopeOfflineAccess, ScopeOpenID, ScopeProfile}) ||
		got.LoginURL != c.LoginURL || got.LoginClient != "backend" || got.RequiresPKCE() {
		t.Errorf("got %+v", got)
	}
	list, err := ListClients(ctx, pool, "acme", "", 10)
	if err != nil || len(list) != 2 || !slices.Equal(list[1].Scopes, got.Scopes) || list[1].LoginClient != "backend" {
		t.Errorf("list: %+v, %v", list, err)
	}
	// Another tenant has no client "backend", so it cannot name one.
	if err := CreateClient(ctx, pool, "globex", c); !errors.Is(err, ErrInvalid) {
		t.Errorf("a login client of another tenant: %v", err)
	}

	got.LoginURL, got.LoginClient, got.Scopes, got.RedirectURIs = "", "", nil, nil
	if err := UpdateClient(ctx, pool, "acme", got); err != nil {
		t.Fatal(err)
	}
	got, _ = GetClient(ctx, pool, "acme", "web")
	if got.LoginURL != "" || got.LoginClient != "" || len(got.Scopes) != 0 || len(got.RedirectURIs) != 0 || len(got.PostLogoutRedirectURIs) != 1 {
		t.Errorf("after update: %+v", got)
	}
	got.PostLogoutRedirectURIs = []string{"http://b.example.com/"}
	if err := UpdateClient(ctx, pool, "acme", got); !errors.Is(err, ErrInvalid) {
		t.Errorf("update with a bad URI: %v", err)
	}
	if err := UpdateClient(ctx, pool, "acme", Client{ID: "ghost"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update of a missing client: %v", err)
	}
	got.PostLogoutRedirectURIs, got.LoginURL, got.LoginClient = nil, "https://login.example.com/", "nobody"
	if err := UpdateClient(ctx, pool, "acme", got); !errors.Is(err, ErrInvalid) {
		t.Errorf("update with a missing login client: %v", err)
	}
}

func TestLoginClientMustBeConfidentialAndStays(t *testing.T) {
	pool, _, _ := tenants(t)
	public := Client{ID: "spa", Public: true, Grants: []string{GrantAuthorizationCode}}
	if err := CreateClient(ctx, pool, "acme", public); err != nil {
		t.Fatal(err)
	}
	backend(t, pool, "acme")
	c := openid()
	c.Public = false
	c.LoginURL, c.LoginClient = "https://login.example.com/", "spa"
	if err := CreateClient(ctx, pool, "acme", c); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a public login client: %v", err)
	}
	c.LoginClient = "backend"
	if err := CreateClient(ctx, pool, "acme", c); err != nil {
		t.Fatal(err)
	}
	if err := DeleteClient(ctx, pool, "acme", "backend"); !errors.Is(err, ErrInvalid) {
		t.Errorf("deleting a login client: %v", err)
	}
	login, _ := GetClient(ctx, pool, "acme", "backend")
	login.Public, login.Grants = true, []string{GrantAuthorizationCode}
	if err := UpdateClient(ctx, pool, "acme", login); !errors.Is(err, ErrInvalid) {
		t.Errorf("making a login client public: %v", err)
	}
	if err := DeleteClient(ctx, pool, "acme", "web"); err != nil {
		t.Fatal(err)
	}
	if err := DeleteClient(ctx, pool, "acme", "backend"); err != nil {
		t.Errorf("deleting a client nobody uses as login client: %v", err)
	}
}

func TestExistingClientsKeepWorking(t *testing.T) {
	pool, _, _ := tenants(t)
	secret := backend(t, pool, "acme")
	client, err := AuthenticateClient(ctx, pool, "acme", "backend", secret)
	if err != nil {
		t.Fatal(err)
	}
	if client.HasOpenIDSettings() || client.LoginClient != "" || len(client.RedirectURIs) != 0 {
		t.Errorf("%+v", client)
	}
	// A row written by the previous release has the defaults of the migration.
	if _, err := pool.Exec(ctx, `INSERT INTO clients (tenant_id, id, name, public, grants, management_api, audience, disabled)
		VALUES ('acme', 'old', '', true, '{authorization_code}', false, '', false)`); err != nil {
		t.Fatal(err)
	}
	old, err := GetClient(ctx, pool, "acme", "old")
	if err != nil || old.HasOpenIDSettings() || !old.RequiresPKCE() {
		t.Errorf("%+v, %v", old, err)
	}
	if err := UpdateClient(ctx, pool, "acme", old); err != nil {
		t.Errorf("an old client can be saved as it is: %v", err)
	}
}
