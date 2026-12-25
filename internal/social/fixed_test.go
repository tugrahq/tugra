package social_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idp/idptest"
	"github.com/tugrahq/tugra/internal/idpstore"
)

// configureGitHub gives acme the GitHub application that the fake accepts.
func (f *fixture) configureGitHub(signUp bool) {
	f.t.Helper()
	f.configure("acme", "github", signUp)
}

// configureMicrosoft gives acme the Microsoft application that the fake accepts,
// for the directory setting and the domains.
func (f *fixture) configureMicrosoft(tenant string, domains []string, signUp bool) {
	f.t.Helper()
	cfg := idpstore.Config{
		Provider: "microsoft", ClientID: idptest.MicrosoftClientID, ClientSecret: []byte(idptest.MicrosoftClientSecret),
		Enabled: true, AllowSignUp: signUp, MicrosoftTenant: tenant, AllowedDomains: domains,
	}
	if err := f.idps.Put(context.Background(), "acme", cfg); err != nil {
		f.t.Fatal(err)
	}
}

func TestGitHubSignsUpAndKeepsTheUserWhenTheLoginNameChanges(t *testing.T) {
	f := newFixture(t)
	f.configureGitHub(true)
	f.fake.SetUser("github", idptest.User{Subject: "9001", Login: "pat", Name: "Pat Person", Email: "pat@example.com", EmailVerified: true})
	_, last := f.browser().signIn("github")
	tok := wantTokens(t, f, last)
	if c := claimsOf(t, tok.body["access_token"].(string)); c["email"] != "pat@example.com" || c["idp"] != "github" {
		t.Errorf("claims %v", c)
	}
	if got := f.results(); len(got) != 1 || got[0] != "github/success" {
		t.Errorf("metrics %v", got)
	}
	if n := f.count(`SELECT count(*) FROM user_identities WHERE provider = 'github' AND subject = '9001' AND issuer = ''`); n != 1 {
		t.Errorf("%d identities named by the numeric id", n)
	}
	// The person renames the account on GitHub and gives the old name to
	// somebody else; the id is the same, so is the user.
	f.fake.SetUser("github", idptest.User{Subject: "9001", Login: "pat-renamed", Name: "Pat Person", Email: "pat@example.com", EmailVerified: true})
	_, last = f.browser().signIn("github")
	_ = wantTokens(t, f, last)
	f.fake.SetUser("github", idptest.User{Subject: "9002", Login: "pat", Name: "Somebody Else", Email: "else@example.com", EmailVerified: true})
	_, last = f.browser().signIn("github")
	_ = wantTokens(t, f, last)
	if n := f.count(`SELECT count(*) FROM users WHERE tenant_id = 'acme'`); n != 2 {
		t.Errorf("%d users: the login name must not name the account", n)
	}
	if n := f.count(`SELECT count(*) FROM user_identities WHERE provider = 'github'`); n != 2 {
		t.Errorf("%d identities", n)
	}
}

func TestGitHubRefusesWithoutAVerifiedPrimaryAddress(t *testing.T) {
	cases := map[string]struct {
		user   idptest.User
		reason string
	}{
		"unverified primary": {idptest.User{Subject: "9001", Login: "a", Email: "a@example.com", EmailVerified: false}, "email_not_verified"},
		"verified, not primary": {idptest.User{Subject: "9001", Login: "a", GitHubEmails: []idptest.GitHubEmail{
			{Email: "other@example.com", Primary: false, Verified: true}, {Email: "a@example.com", Primary: true, Verified: false}}}, "email_not_verified"},
		"no address":       {idptest.User{Subject: "9001", Login: "a", GitHubEmails: []idptest.GitHubEmail{}}, "email_missing"},
		"only not primary": {idptest.User{Subject: "9001", Login: "a", GitHubEmails: []idptest.GitHubEmail{{Email: "x@example.com", Verified: true}}}, "email_missing"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.configureGitHub(true)
			f.fake.SetUser("github", c.user)
			_, last := f.browser().signIn("github")
			wantAppError(t, last, "access_denied")
			if got := f.results(); len(got) != 1 || got[0] != "github/"+c.reason {
				t.Errorf("metrics %v, want %s", got, c.reason)
			}
			if n := f.count(`SELECT count(*) FROM users WHERE tenant_id = 'acme'`); n != 0 {
				t.Errorf("%d users were made", n)
			}
		})
	}
}

func TestGitHubLinksAnExistingUserByTheVerifiedPrimaryAddress(t *testing.T) {
	f := newFixture(t)
	f.configureGitHub(false)
	ada := f.user("acme", directory.Profile{Email: "ada@example.com", Name: "Ada"}, "correct horse battery")
	f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
	f.fake.SetUser("github", idptest.User{Subject: "7", Login: "ada", Email: "ada@example.com", EmailVerified: true})
	_, last := f.browser().signIn("github")
	_ = wantTokens(t, f, last)
	if n := f.count(`SELECT count(*) FROM user_identities WHERE provider = 'github' AND user_id = $1`, ada.ID); n != 1 {
		t.Errorf("%d identities of the user", n)
	}
	// A known identity keeps signing in when the address is gone.
	f.fake.SetUser("github", idptest.User{Subject: "7", Login: "ada", GitHubEmails: []idptest.GitHubEmail{}})
	_, last = f.browser().signIn("github")
	_ = wantTokens(t, f, last)
}

func TestGitHubProviderFailures(t *testing.T) {
	for name, c := range map[string]struct {
		defect idptest.Defect
		result string
	}{
		"code refused":   {idptest.TokenInvalidGrant, "github/provider_denied"},
		"client refused": {idptest.TokenInvalidClient, "github/provider_unavailable"},
		"api down":       {idptest.API500, "github/provider_unavailable"},
		"no token":       {idptest.NoAccessToken, "github/provider_unavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.configureGitHub(true)
			f.fake.Set(c.defect)
			_, last := f.browser().signIn("github")
			loc := last.location().Query().Get("error")
			if loc == "" {
				t.Fatalf("no error: %d %s", last.StatusCode, last.Header.Get("Location"))
			}
			if got := f.results(); len(got) != 1 || got[0] != c.result {
				t.Errorf("metrics %v, want %s", got, c.result)
			}
		})
	}
}

func TestMicrosoftSignsUpWithAVerifiedDomain(t *testing.T) {
	f := newFixture(t)
	f.configureMicrosoft("common", []string{"example.com"}, true)
	f.fake.SetUser("microsoft", idptest.User{Subject: "ms-1", Name: "Pat Person", Email: "pat@example.com", XmsEdov: true})
	_, last := f.browser().signIn("microsoft")
	tok := wantTokens(t, f, last)
	if c := claimsOf(t, tok.body["access_token"].(string)); c["email"] != "pat@example.com" || c["idp"] != "microsoft" {
		t.Errorf("claims %v", c)
	}
	if got := f.results(); len(got) != 1 || got[0] != "microsoft/success" {
		t.Errorf("metrics %v", got)
	}
}

func TestMicrosoftRules(t *testing.T) {
	const dir = "11111111-2222-3333-4444-555555555555"
	cases := map[string]struct {
		setting string
		domains []string
		user    idptest.User
		result  string
	}{
		"work account without xms_edov":            {dir, nil, idptest.User{Subject: "1", Email: "pat@example.com", TenantID: dir}, "email_not_verified"},
		"work account, domain listed, no xms_edov": {"common", []string{"example.com"}, idptest.User{Subject: "1", Email: "pat@example.com"}, "domain_not_allowed"},
		"domain not listed":                        {"common", []string{"corp.example"}, idptest.User{Subject: "1", Email: "pat@example.com", XmsEdov: true}, "domain_not_allowed"},
		"subdomain of a listed domain":             {"common", []string{"example.com"}, idptest.User{Subject: "1", Email: "pat@mail.example.com", XmsEdov: true}, "domain_not_allowed"},
		"personal account, organizations": {"organizations", []string{"example.com"}, idptest.User{
			Subject: "1", Email: "pat@example.com", TenantID: personalDirectory}, "token_invalid"},
		"work account, consumers":    {"consumers", nil, idptest.User{Subject: "1", Email: "pat@example.com", XmsEdov: true}, "token_invalid"},
		"other directory":            {dir, nil, idptest.User{Subject: "1", Email: "pat@example.com", XmsEdov: true}, "token_invalid"},
		"no address":                 {dir, nil, idptest.User{Subject: "1", TenantID: dir}, "email_missing"},
		"personal, address unlisted": {"common", []string{"corp.example"}, idptest.User{Subject: "1", Email: "pat@outlook.example", TenantID: personalDirectory}, "domain_not_allowed"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.configureMicrosoft(c.setting, c.domains, true)
			f.fake.SetUser("microsoft", c.user)
			_, last := f.browser().signIn("microsoft")
			wantAppError(t, last, "access_denied")
			if got := f.results(); len(got) != 1 || got[0] != "microsoft/"+c.result {
				t.Errorf("metrics %v, want %s", got, c.result)
			}
			if n := f.count(`SELECT count(*) FROM users WHERE tenant_id = 'acme'`); n != 0 {
				t.Errorf("%d users were made", n)
			}
		})
	}
}

func TestMicrosoftAcceptsTheDirectoryOfTheSetting(t *testing.T) {
	const dir = "11111111-2222-3333-4444-555555555555"
	for name, c := range map[string]struct {
		setting string
		user    idptest.User
	}{
		"one directory":    {dir, idptest.User{Subject: "1", Email: "pat@example.com", TenantID: dir, XmsEdov: true}},
		"personal account": {"consumers", idptest.User{Subject: "1", Email: "pat@outlook.example", TenantID: personalDirectory}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.configureMicrosoft(c.setting, nil, true)
			f.fake.SetUser("microsoft", c.user)
			_, last := f.browser().signIn("microsoft")
			_ = wantTokens(t, f, last)
		})
	}
}

func TestMicrosoftButtonsAndNames(t *testing.T) {
	f := newFixture(t)
	f.configureMicrosoft("common", []string{"example.com"}, true)
	f.configureGitHub(true)
	b := f.browser()
	auth := b.get(authorizeURL())
	page := b.get(auth.Header.Get("Location"))
	if page.StatusCode != http.StatusOK || !strings.Contains(page.body, "Continue with Microsoft") || !strings.Contains(page.body, "Continue with GitHub") {
		t.Fatalf("%d\n%s", page.StatusCode, page.body)
	}
}

// personalDirectory is the tid of the tokens of personal Microsoft accounts.
const personalDirectory = "9188040d-6c67-4c5b-b112-36a304b66dad"
