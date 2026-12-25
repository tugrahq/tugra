package idp_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idp/idptest"
)

const otherDirectory = "11111111-2222-3333-4444-555555555555"

// microsoftFlow signs in at the fake with the tenant setting and the person.
func microsoftFlow(t *testing.T, setting string, u idptest.User) (idp.Claims, error) {
	t.Helper()
	f := idptest.New(t)
	f.SetUser("microsoft", u)
	fl := newFlow(t, f, "microsoft")
	fl.cfg.MicrosoftTenant = setting
	return fl.run(t)
}

func TestMicrosoftHappyPath(t *testing.T) {
	c, err := microsoftFlow(t, "common", idptest.User{Subject: "ms-1", Email: "Pat@Example.com", Name: "Pat Person", XmsEdov: true})
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "ms-1" || c.Email != "pat@example.com" || !c.EmailVerified || c.Name != "Pat Person" {
		t.Errorf("claims %+v", c)
	}
}

// The address of a work account is set by the administrator of its directory.
func TestMicrosoftAddressIsVerifiedOnlyByProof(t *testing.T) {
	for _, tc := range []struct {
		name string
		user idptest.User
		want bool
	}{
		{"work account with xms_edov", idptest.User{Subject: "1", Email: "a@example.com", XmsEdov: true}, true},
		{"work account without proof", idptest.User{Subject: "1", Email: "a@example.com"}, false},
		{"personal account", idptest.User{Subject: "1", Email: "a@example.org", TenantID: idp.MicrosoftPersonalTenant}, true},
		{"personal account without an address", idptest.User{Subject: "1", TenantID: idp.MicrosoftPersonalTenant}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := microsoftFlow(t, "common", tc.user)
			if err != nil {
				t.Fatal(err)
			}
			if c.EmailVerified != tc.want {
				t.Errorf("EmailVerified = %v, want %v", c.EmailVerified, tc.want)
			}
		})
	}
}

func TestMicrosoftTenantSetting(t *testing.T) {
	work := idptest.User{Subject: "1", Email: "a@example.com", XmsEdov: true}
	personal := idptest.User{Subject: "1", Email: "a@example.org", TenantID: idp.MicrosoftPersonalTenant}
	other := idptest.User{Subject: "1", Email: "a@example.com", XmsEdov: true, TenantID: otherDirectory}
	for _, tc := range []struct {
		name    string
		setting string
		user    idptest.User
		ok      bool
	}{
		{"common takes a work account", "common", work, true},
		{"common takes a personal account", "common", personal, true},
		{"organizations takes a work account", "organizations", work, true},
		{"organizations refuses a personal account", "organizations", personal, false},
		{"consumers takes a personal account", "consumers", personal, true},
		{"consumers refuses a work account", "consumers", work, false},
		{"a directory takes its own", otherDirectory, other, true},
		{"a directory refuses another", otherDirectory, work, false},
		{"a directory refuses a personal account", otherDirectory, personal, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := microsoftFlow(t, tc.setting, tc.user)
			if tc.ok && err != nil {
				t.Fatal(err)
			}
			if !tc.ok && !errors.Is(err, idp.ErrInvalidToken) {
				t.Fatalf("err = %v, want an invalid token", err)
			}
		})
	}
}

// A token of the directory X says that it is from the issuer of the directory
// Y: the issuer is built from the tid, so that it cannot.
func TestMicrosoftIssuerFollowsTheDirectory(t *testing.T) {
	f := idptest.New(t)
	f.SetUser("microsoft", idptest.User{Subject: "1", Email: "a@example.com", XmsEdov: true, TenantID: otherDirectory})
	f.Set(idptest.WrongIssuer)
	fl := newFlow(t, f, "microsoft")
	if _, err := fl.run(t); !errors.Is(err, idp.ErrInvalidToken) {
		t.Fatalf("err = %v", err)
	}
}

func TestMicrosoftRefusesABadTenantSetting(t *testing.T) {
	for _, setting := range []string{"", "../x", "COMMON", "common/../x", "a b"} {
		f := idptest.New(t)
		p, _ := f.Registry().Provider("microsoft")
		cfg := f.Config("microsoft")
		cfg.MicrosoftTenant = setting
		_, err := p.Exchange(context.Background(), cfg, "code", redirect, "v", "n")
		if !errors.Is(err, idp.ErrBadClient) {
			t.Errorf("%q: %v", setting, err)
		}
		u := p.AuthURL(idp.AuthParams{ClientID: cfg.ClientID, RedirectURI: redirect, State: "s", Nonce: "n", MicrosoftTenant: setting})
		if strings.Contains(u, "{tenant}") || strings.Contains(u, "/x/") {
			t.Errorf("%q: %s", setting, u)
		}
	}
}

func TestMicrosoftAuthURL(t *testing.T) {
	p := idp.NewMicrosoft(idp.Endpoints{IssuerTemplate: "https://login.microsoftonline.com/{tid}/v2.0",
		Authorization: "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize", Token: "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
		JWKS: "https://login.microsoftonline.com/common/discovery/v2.0/keys"}, nil)
	u := p.AuthURL(idp.AuthParams{ClientID: "c", RedirectURI: "https://id.example.com/cb", State: "s", Nonce: "n", CodeChallenge: "ch", MicrosoftTenant: "organizations", Reauth: true})
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host != "login.microsoftonline.com" || parsed.Path != "/organizations/oauth2/v2.0/authorize" {
		t.Fatalf("%s %v", u, err)
	}
	q := parsed.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != "ch" || q.Get("prompt") != "login" || q.Get("scope") != "openid email profile" || q.Get("nonce") != "n" {
		t.Errorf("query %v", q)
	}
}

func TestMicrosoftDefaultsHaveFixedHosts(t *testing.T) {
	// The default registry names no other host than login.microsoftonline.com,
	// github.com and api.github.com: the settings of a tenant cannot change that.
	p, ok := idp.Default(nil).Provider("microsoft")
	if !ok || p.Name() != "microsoft" {
		t.Fatalf("%v %v", p, ok)
	}
	u := p.AuthURL(idp.AuthParams{ClientID: "c", MicrosoftTenant: "common"})
	if !strings.HasPrefix(u, "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?") {
		t.Error(u)
	}
	g, ok := idp.Default(nil).Provider("github")
	if !ok || g.Name() != "github" || !strings.HasPrefix(g.AuthURL(idp.AuthParams{ClientID: "c"}), "https://github.com/login/oauth/authorize?") {
		t.Errorf("%v %v", g, ok)
	}
}

func TestValidMicrosoftTenant(t *testing.T) {
	for s, want := range map[string]bool{
		"common": true, "organizations": true, "consumers": true, otherDirectory: true, idp.MicrosoftPersonalTenant: true,
		"": false, "Common": false, "contoso.com": false, otherDirectory + "x": false, "common/": false,
	} {
		if got := idp.ValidMicrosoftTenant(s); got != want {
			t.Errorf("%q: %v", s, got)
		}
	}
	if !idp.MicrosoftMultiTenant("common") || !idp.MicrosoftMultiTenant("organizations") || idp.MicrosoftMultiTenant("consumers") || idp.MicrosoftMultiTenant(otherDirectory) {
		t.Error("multi tenant")
	}
}

// ---- GitHub ----------------------------------------------------------------

func githubExchange(t *testing.T, f *idptest.Fake) (idp.Claims, error) {
	t.Helper()
	fl := newFlow(t, f, "github")
	return fl.run(t)
}

func TestGitHubHappyPath(t *testing.T) {
	f := idptest.New(t)
	f.SetUser("github", idptest.User{Subject: "4242", Login: "pat", Name: "Pat Person", Email: "Pat@Example.com", EmailVerified: true})
	c, err := githubExchange(t, f)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "4242" || c.Email != "pat@example.com" || !c.EmailVerified || c.Name != "Pat Person" {
		t.Errorf("claims %+v", c)
	}
	if f.Requests("api_user") != 1 || f.Requests("api_emails") != 1 {
		t.Errorf("api requests: %d %d", f.Requests("api_user"), f.Requests("api_emails"))
	}
}

// The login name is not part of the claims: renaming the account changes nothing.
func TestGitHubSubjectIsTheNumericID(t *testing.T) {
	f := idptest.New(t)
	f.SetUser("github", idptest.User{Subject: "4242", Login: "first", Email: "a@example.com", EmailVerified: true})
	a, err := githubExchange(t, f)
	if err != nil {
		t.Fatal(err)
	}
	f.SetUser("github", idptest.User{Subject: "4242", Login: "second", Email: "a@example.com", EmailVerified: true})
	b, err := githubExchange(t, f)
	if err != nil {
		t.Fatal(err)
	}
	if a.Subject != b.Subject || a.Subject != "4242" {
		t.Errorf("subjects %q %q", a.Subject, b.Subject)
	}
}

func TestGitHubPrimaryAddress(t *testing.T) {
	for _, tc := range []struct {
		name      string
		emails    []idptest.GitHubEmail
		wantEmail string
		verified  bool
	}{
		{"verified primary", []idptest.GitHubEmail{{Email: "x@example.com", Verified: true}, {Email: "p@example.com", Primary: true, Verified: true}}, "p@example.com", true},
		{"unverified primary", []idptest.GitHubEmail{{Email: "x@example.com", Verified: true}, {Email: "p@example.com", Primary: true}}, "p@example.com", false},
		{"no primary", []idptest.GitHubEmail{{Email: "x@example.com", Verified: true}}, "", false},
		{"no address", []idptest.GitHubEmail{}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := idptest.New(t)
			f.SetUser("github", idptest.User{Subject: "9", Login: "a", GitHubEmails: tc.emails})
			c, err := githubExchange(t, f)
			if err != nil {
				t.Fatal(err)
			}
			if c.Email != tc.wantEmail || c.EmailVerified != tc.verified {
				t.Errorf("email %q verified %v", c.Email, c.EmailVerified)
			}
		})
	}
}

func TestGitHubTokenWithoutTheRightToAddresses(t *testing.T) {
	f := idptest.New(t)
	f.Set(idptest.EmailsForbidden)
	c, err := githubExchange(t, f)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject == "" || c.Email != "" || c.EmailVerified {
		t.Errorf("claims %+v", c)
	}
}

func TestGitHubFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		defect idptest.Defect
		want   error
	}{
		{"token endpoint 500", idptest.Token500, idp.ErrUnavailable},
		{"token not JSON", idptest.TokenNotJSON, idp.ErrUnavailable},
		{"code refused", idptest.TokenInvalidGrant, idp.ErrBadGrant},
		{"client refused", idptest.TokenInvalidClient, idp.ErrBadClient},
		{"no access token", idptest.NoAccessToken, idp.ErrUnavailable},
		{"api 500", idptest.API500, idp.ErrUnavailable},
		{"id is not a number", idptest.BadUserID, idp.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := idptest.New(t)
			f.Set(tc.defect)
			if _, err := githubExchange(t, f); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestGitHubChecksTheCodeVerifierAndTheSingleUse(t *testing.T) {
	f := idptest.New(t)
	fl := newFlow(t, f, "github")
	fl.exchangeVerifier = "not-the-verifier-0123456789012345678901234567890"
	if _, err := fl.run(t); !errors.Is(err, idp.ErrBadGrant) {
		t.Fatalf("wrong verifier: %v", err)
	}
	fl = newFlow(t, f, "github")
	sum := sha256.Sum256([]byte(fl.verifier))
	cb, err := f.Authorize(fl.p.AuthURL(idp.AuthParams{ClientID: fl.cfg.ClientID, RedirectURI: redirect, State: "s", CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:])}))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := fl.p.Exchange(ctx, fl.cfg, cb.Values.Get("code"), redirect, fl.verifier, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := fl.p.Exchange(ctx, fl.cfg, cb.Values.Get("code"), redirect, fl.verifier, ""); !errors.Is(err, idp.ErrBadGrant) {
		t.Fatalf("second use: %v", err)
	}
	if _, err := fl.p.Exchange(ctx, idp.ClientConfig{ClientID: fl.cfg.ClientID}, "c", redirect, "v", ""); !errors.Is(err, idp.ErrBadClient) {
		t.Fatalf("no secret: %v", err)
	}
}

func TestGitHubHasNoIDToken(t *testing.T) {
	f := idptest.New(t)
	p, _ := f.Registry().Provider("github")
	if _, err := p.VerifyIDToken(context.Background(), f.Config("github"), "a.b.c", "n"); !errors.Is(err, idp.ErrInvalidToken) {
		t.Fatalf("err = %v", err)
	}
	if p.ResponseMode() != "query" {
		t.Error(p.ResponseMode())
	}
}

func TestGitHubAuthURL(t *testing.T) {
	u := idp.NewGitHub(idp.Endpoints{Authorization: "https://github.com/login/oauth/authorize", Token: "https://github.com/login/oauth/access_token", API: "https://api.github.com"}, nil).
		AuthURL(idp.AuthParams{ClientID: "c", RedirectURI: "https://id.example.com/cb", State: "s", CodeChallenge: "ch", Reauth: true})
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	q := parsed.Query()
	if parsed.Host != "github.com" || q.Get("scope") != "read:user user:email" || q.Get("code_challenge_method") != "S256" || q.Get("state") != "s" || q.Get("client_id") != "c" {
		t.Errorf("%s", u)
	}
}
