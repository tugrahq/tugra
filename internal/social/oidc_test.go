package social_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idp/idptest"
	"github.com/tugrahq/tugra/internal/idpstore"
)

// configureOIDC gives acme a generic provider at the fake.
func (f *fixture) configureOIDC(mod func(*idpstore.Config)) {
	f.t.Helper()
	cfg := idpstore.Config{
		Provider: corpSlug, ClientID: idptest.OIDCClientID, ClientSecret: []byte(idptest.OIDCClientSecret),
		Enabled: true, AllowSignUp: true, Issuer: f.oidc.Issuer(), ButtonLabel: "Corp SSO",
	}
	if mod != nil {
		mod(&cfg)
	}
	if err := f.idps.Put(context.Background(), "acme", cfg); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) clearObserved() {
	f.mu.Lock()
	f.observed = nil
	f.mu.Unlock()
}

func (f *fixture) person(email string, verified bool) {
	f.oidc.SetUser("acme", idptest.User{Subject: "corp-sub-1", Email: email, Name: "Pat Person", EmailVerified: verified})
}

func TestGenericProviderSignsUp(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(nil)
	f.person("pat@example.com", true)
	_, last := f.browser().signIn(corpSlug)
	tok := wantTokens(t, f, last)
	claims := claimsOf(t, tok.body["access_token"].(string))
	if claims["email"] != "pat@example.com" || claims["idp"] != corpSlug {
		t.Errorf("claims %v", claims)
	}
	if _, name := f.ssoRow(); name == nil || *name != corpSlug {
		t.Errorf("the idp of the session is %v", name)
	}
	if got := f.results(); len(got) != 1 || got[0] != "oidc/success" {
		t.Errorf("metrics %v: the label is the type of the provider, not its slug", got)
	}
	if n := f.count(`SELECT count(*) FROM user_identities WHERE provider = $1 AND issuer = $2`, corpSlug, f.oidc.Issuer()); n != 1 {
		t.Errorf("%d identities with the issuer", n)
	}
	// The same person signs in again.
	_, last = f.browser().signIn(corpSlug)
	_ = wantTokens(t, f, last)
	if n := f.count(`SELECT count(*) FROM users WHERE tenant_id = 'acme' AND email = 'pat@example.com'`); n != 1 {
		t.Errorf("%d users", n)
	}
}

func TestGenericProviderButtonOnTheSignInPage(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(nil)
	b := f.browser()
	auth := b.get(authorizeURL())
	page := b.get(auth.Header.Get("Location"))
	if page.StatusCode != http.StatusOK || !strings.Contains(page.body, "Continue with Corp SSO") || !strings.Contains(page.body, "login/social/corp?") {
		t.Fatalf("%d\n%s", page.StatusCode, page.body)
	}
	// The page keeps the label as text.
	f.configureOIDC(func(c *idpstore.Config) { c.ButtonLabel = `<b>Corp</b> & "co"` })
	page = f.browser().get(f.browser().get(authorizeURL()).Header.Get("Location"))
	if strings.Contains(page.body, "<b>Corp</b>") || !strings.Contains(page.body, "&lt;b&gt;Corp&lt;/b&gt;") {
		t.Errorf("label is not escaped:\n%s", page.body)
	}
	// Without a label the button has the slug.
	f.configureOIDC(func(c *idpstore.Config) { c.ButtonLabel = "" })
	page = f.browser().get(f.browser().get(authorizeURL()).Header.Get("Location"))
	if !strings.Contains(page.body, "Continue with corp") {
		t.Errorf("no button with the slug:\n%s", page.body)
	}
	// A provider that is turned off has no button, and no start.
	f.setEnabled("acme", corpSlug, false)
	page = f.browser().get(f.browser().get(authorizeURL()).Header.Get("Location"))
	if strings.Contains(page.body, "login/social/corp") {
		t.Error("a disabled provider has a button")
	}
	if res := f.browser().get(publicURL + "/t/acme/login/social/corp?request=x&origin=page"); res.StatusCode != http.StatusBadRequest {
		t.Errorf("start of a disabled provider: %d", res.StatusCode)
	}
}

func TestGenericProviderNeedsAnIssuerAndASecret(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(nil)
	f.exec(`UPDATE identity_providers SET client_secret = ''::bytea WHERE provider = $1`, corpSlug)
	b := f.browser()
	auth := b.get(authorizeURL("idp_hint", corpSlug))
	loc := auth.location()
	if loc.Query().Get("error") != "invalid_request" {
		t.Fatalf("%d %s", auth.StatusCode, loc)
	}
}

func TestGenericProviderWithoutSignUp(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(func(c *idpstore.Config) { c.AllowSignUp = false })
	f.person("pat@example.com", true)
	_, last := f.browser().signIn(corpSlug)
	wantAppError(t, last, "access_denied")
	if got := f.results(); len(got) != 1 || got[0] != "oidc/sign_up_disabled" {
		t.Errorf("metrics %v", got)
	}
}

// The address of an account that exists is not enough to sign in to it through
// a provider that an administrator can point anywhere.
func TestGenericProviderDoesNotLinkByAddressByDefault(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(nil)
	ada := f.user("acme", directory.Profile{Email: "ada@example.com"}, "correct horse battery")
	f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
	f.person("ada@example.com", true)
	_, last := f.browser().signIn(corpSlug)
	wantAppError(t, last, "access_denied")
	if got := f.results(); len(got) != 1 || got[0] != "oidc/account_exists" {
		t.Errorf("metrics %v", got)
	}
	if n := f.count(`SELECT count(*) FROM user_identities`); n != 0 {
		t.Errorf("%d identities", n)
	}
	fails := f.audit(t, "acme", "user.sign_in")
	if len(fails) != 1 || fails[0].Details["reason"] != "account_exists" || fails[0].Details["idp"] != corpSlug {
		t.Fatalf("audit %+v", fails)
	}
	if strings.Contains(strings.ToLower(f.logs.String()), "ada@example.com") {
		t.Error("the address is in the logs")
	}
	// An invited user is the same.
	if _, err := directory.CreateInvitedUser(context.Background(), f.pool, "acme", directory.Profile{Email: "invited@example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	f.oidc.SetUser("acme", idptest.User{Subject: "corp-sub-2", Email: "invited@example.com", EmailVerified: true})
	_, last = f.browser().signIn(corpSlug)
	wantAppError(t, last, "access_denied")
}

func TestGenericProviderLinksByAddressWhenSet(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(func(c *idpstore.Config) {
		c.LinkByEmail = true
		c.AllowedDomains = []string{"example.com"}
	})
	ada := f.user("acme", directory.Profile{Email: "ada@example.com"}, "correct horse battery")
	f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
	f.person("ada@example.com", true)
	_, last := f.browser().signIn(corpSlug)
	tok := wantTokens(t, f, last)
	if claimsOf(t, tok.body["access_token"].(string))["email"] != "ada@example.com" {
		t.Errorf("claims %v", claimsOf(t, tok.body["access_token"].(string)))
	}
	if got := identityRows(t, f, ada); len(got) != 1 || got[0].Provider != corpSlug {
		t.Errorf("identities %+v", got)
	}
	// An address outside the list does not pass, whatever the provider says.
	f.oidc.SetUser("acme", idptest.User{Subject: "corp-sub-9", Email: "ada@evil.example", EmailVerified: true})
	_, last = f.browser().signIn(corpSlug)
	wantAppError(t, last, "access_denied")
}

func TestGenericProviderNeverLinksAManagementUserByAddress(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(func(c *idpstore.Config) {
		c.LinkByEmail = true
		c.AllowedDomains = []string{"example.com"}
	})
	root := f.user("acme", directory.Profile{Email: "root@example.com"}, "correct horse battery")
	f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, root.ID)
	if err := directory.CreateRole(context.Background(), f.pool, "acme", directory.Role{ID: "operator", Name: "Operator", Permissions: []string{"tugra:users:read"}}); err != nil {
		t.Fatal(err)
	}
	if err := directory.AssignRole(context.Background(), f.pool, "acme", root.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	f.oidc.SetUser("acme", idptest.User{Subject: "corp-sub-1", Email: "root@example.com", EmailVerified: true})
	_, last := f.browser().signIn(corpSlug)
	wantAppError(t, last, "access_denied")
	if got := f.results(); len(got) != 1 || got[0] != "oidc/account_privileged" {
		t.Errorf("metrics %v", got)
	}
	if n := f.count(`SELECT count(*) FROM user_identities`); n != 0 {
		t.Errorf("%d identities", n)
	}
}

// A provider that is made again under the slug at another server does not sign
// in the people of the first one.
func TestGenericProviderIssuerSwap(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(nil)
	f.person("pat@example.com", true)
	_, last := f.browser().signIn(corpSlug)
	_ = wantTokens(t, f, last)

	other := idptest.NewOIDC(t)
	other.RegisterRedirect(publicURL + "/t/acme/login/social/" + corpSlug + "/callback")
	other.SetUser("acme", idptest.User{Subject: "corp-sub-1", Email: "someone-else@example.com", EmailVerified: true})
	f.exec(`UPDATE identity_providers SET issuer = $1 WHERE provider = $2`, other.Issuer(), corpSlug)
	f.clearObserved()
	b := f.browser()
	auth := b.get(authorizeURL("idp_hint", corpSlug))
	w := b.throughProvider(b.get(auth.Header.Get("Location")))
	wantAppError(t, w.callback, "access_denied")
	if got := f.results(); len(got) != 1 || got[0] != "oidc/issuer_changed" {
		t.Errorf("metrics %v", got)
	}
}

func TestGenericProviderUnavailable(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(nil)
	f.person("pat@example.com", true)
	f.oidc.SetFault("discovery", "500")
	b := f.browser()
	auth := b.get(authorizeURL("idp_hint", corpSlug))
	start := b.get(auth.Header.Get("Location"))
	wantAppError(t, start, "temporarily_unavailable")
	if got := f.results(); len(got) != 1 || got[0] != "oidc/provider_unavailable" {
		t.Errorf("metrics %v", got)
	}
	if strings.Contains(f.logs.String(), f.oidc.Issuer()) || strings.Contains(start.body, "127.0.0.1") {
		t.Error("the address of the issuer is in the logs or the answer")
	}
	// From the sign-in page the person is sent back to the page.
	page := f.browser()
	_, startURL := page.pageStart(corpSlug)
	back := page.get(startURL)
	if loc := back.location(); back.StatusCode != http.StatusSeeOther || loc.Path != "/t/acme/login" || loc.Query().Get("social_error") != corpSlug {
		t.Fatalf("%d %s", back.StatusCode, loc)
	}
	again := page.get(back.Header.Get("Location"))
	if !strings.Contains(again.body, "Sign-in with Corp SSO did not work") {
		t.Errorf("no alert:\n%s", again.body)
	}
}

// The alert names only a provider that the tenant offers: the query is not
// trusted.
func TestSignInPageDoesNotRepeatTheQuery(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(nil)
	b := f.browser()
	pageURL, _ := b.pageStart(corpSlug)
	pu, _ := url.Parse(pageURL)
	req := pu.Query().Get("request")
	for _, name := range []string{"not-offered", "<script>alert(1)</script>", "oidc"} {
		got := b.get(publicURL + "/t/acme/login?" + url.Values{"request": {req}, "social_error": {name}}.Encode())
		if strings.Contains(got.body, "Sign-in with") || strings.Contains(got.body, "<script>alert") {
			t.Errorf("%q: %s", name, got.body)
		}
	}
}

func TestGenericProviderEmailTrust(t *testing.T) {
	// Entra ID has no email_verified claim.
	f := newFixture(t)
	f.configureOIDC(func(c *idpstore.Config) {
		c.EmailTrust = idpstore.TrustDomains
		c.AllowedDomains = []string{"example.com"}
	})
	f.oidc.SetClaims(func(c map[string]any) { delete(c, "email_verified") })
	f.person("pat@example.com", false)
	_, last := f.browser().signIn(corpSlug)
	_ = wantTokens(t, f, last)

	// Without the setting the same answer is not a verified address.
	g := newFixture(t)
	g.configureOIDC(nil)
	g.oidc.SetClaims(func(c map[string]any) { delete(c, "email_verified") })
	g.person("pat@example.com", false)
	_, last = g.browser().signIn(corpSlug)
	wantAppError(t, last, "access_denied")
	if got := g.results(); len(got) != 1 || got[0] != "oidc/email_not_verified" {
		t.Errorf("metrics %v", got)
	}

	// With the claim of Microsoft the address is verified without the setting.
	h := newFixture(t)
	h.configureOIDC(nil)
	h.oidc.SetClaims(func(c map[string]any) { delete(c, "email_verified"); c["xms_edov"] = true })
	h.person("pat@example.com", false)
	_, last = h.browser().signIn(corpSlug)
	_ = wantTokens(t, h, last)

	// An address outside the domains is not vouched for.
	k := newFixture(t)
	k.configureOIDC(func(c *idpstore.Config) {
		c.EmailTrust = idpstore.TrustDomains
		c.AllowedDomains = []string{"example.com"}
	})
	k.person("pat@elsewhere.example", false)
	_, last = k.browser().signIn(corpSlug)
	wantAppError(t, last, "access_denied")
}

func TestGenericProviderOnTheAccountPage(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(nil)
	ada := known(f)
	f.oidc.SetUser("acme", idptest.User{Subject: "corp-ada", Email: "ada@corp.example", EmailVerified: true})
	b := f.browser()
	b.signedInAs(ada)
	page := b.get(accountURL)
	if !strings.Contains(page.body, "Link Corp SSO") {
		t.Fatalf("no link button:\n%s", page.body)
	}
	wantResult(t, b.linkVia(corpSlug, adaPassword), "linked")
	rows := identityRows(t, f, ada)
	if len(rows) != 1 || rows[0].Provider != corpSlug {
		t.Fatalf("identities %+v", rows)
	}
	if n := f.count(`SELECT count(*) FROM user_identities WHERE user_id = $1 AND issuer = $2`, ada.ID, f.oidc.Issuer()); n != 1 {
		t.Errorf("the issuer is not kept")
	}
	if q := f.oidc.LastAuthQuery(); q.Get("prompt") != "login" {
		t.Errorf("a link does not ask the provider for a new sign-in: %v", q)
	}
	// The page names it with the label and no longer offers it.
	page = b.get(accountURL)
	if !strings.Contains(page.body, "Corp SSO") || strings.Contains(page.body, "Link Corp SSO") {
		t.Errorf("account page:\n%s", page.body)
	}
	// Now the person signs in with it.
	_, last := f.browser().signIn(corpSlug)
	_ = wantTokens(t, f, last)
}

func TestGenericProviderIsNotForNativeApps(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(nil)
	if idpstore.Valid(corpSlug) {
		t.Fatal("the native sign-in takes a generic provider")
	}
}
