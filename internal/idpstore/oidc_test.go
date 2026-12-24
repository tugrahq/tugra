package idpstore_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/idpstore"
)

const oidcSecret = "oidc-client-secret-that-must-not-leak"

func entra() idpstore.Config {
	return idpstore.Config{
		Provider: "corp-entra", Issuer: "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
		ClientID: "app-id", ClientSecret: []byte(oidcSecret), Enabled: true, Scopes: []string{"offline_access"}, ButtonLabel: "Acme staff",
	}
}

func TestGenericProviderRoundTrip(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	if err := s.Put(ctx, "acme", entra()); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, "acme", "corp-entra")
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != "oidc" || got.Issuer != entra().Issuer || got.ClientID != "app-id" || !got.Enabled || !got.ClientSecretSet || got.PrivateKeySet ||
		got.ButtonLabel != "Acme staff" || got.LinkByEmail || got.EmailTrust != "claim" || len(got.Scopes) != 1 || got.Scopes[0] != "offline_access" {
		t.Errorf("Get: %+v", got)
	}
	eff, err := s.Effective(ctx, "acme", "corp-entra")
	if err != nil || string(eff.ClientSecret) != oidcSecret || eff.Issuer != entra().Issuer {
		t.Errorf("Effective: %+v %v", eff, err)
	}
	// The secret is encrypted, and bound to the provider it belongs to.
	var raw []byte
	if err := pool.QueryRow(ctx, "SELECT client_secret FROM identity_providers WHERE tenant_id = 'acme' AND provider = 'corp-entra'").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), oidcSecret) || len(raw) == 0 {
		t.Error("the secret is stored in clear")
	}
	var typ string
	if err := pool.QueryRow(ctx, "SELECT type FROM identity_providers WHERE provider = 'corp-entra'").Scan(&typ); err != nil || typ != "oidc" {
		t.Errorf("type = %q, %v", typ, err)
	}
	// The secret that is left out stays while the issuer and the client id stay.
	again := entra()
	again.ClientSecret, again.Enabled = nil, false
	if err := s.Put(ctx, "acme", again); err != nil {
		t.Fatal(err)
	}
	if eff, _ := s.Effective(ctx, "acme", "corp-entra"); string(eff.ClientSecret) != oidcSecret || eff.Enabled {
		t.Errorf("kept secret: %+v", eff)
	}
	// A changed issuer or client id needs a new secret.
	for name, mutate := range map[string]func(*idpstore.Config){
		"issuer": func(c *idpstore.Config) {
			c.Issuer = "https://login.microsoftonline.com/99999999-2222-3333-4444-555555555555/v2.0"
		},
		"client id": func(c *idpstore.Config) { c.ClientID = "other-app" },
	} {
		c := again
		mutate(&c)
		if err := s.Put(ctx, "acme", c); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s changed without a secret: %v", name, err)
		}
	}
	// Another tenant does not see it, and the list has it.
	if _, err := s.Get(ctx, "globex", "corp-entra"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("other tenant: %v", err)
	}
	list, err := s.List(ctx, "acme")
	if err != nil || len(list) != 1 || list[0].Provider != "corp-entra" {
		t.Errorf("List: %+v %v", list, err)
	}
	// It is not offered on the sign-in page before the flow exists.
	if on, err := s.Enabled(ctx, "acme"); err != nil || len(on) != 0 {
		t.Errorf("Enabled: %v %v", on, err)
	}
	if err := s.Delete(ctx, "acme", "corp-entra"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "acme", "corp-entra"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("second Delete: %v", err)
	}
}

func TestSlugs(t *testing.T) {
	for _, ok := range []string{"corp-entra", "okta", "kc1", "a-b", "abc", strings.Repeat("a", 32)} {
		if !idpstore.Slug(ok) || !idpstore.ValidKey(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{
		"", "ab", "1abc", "-abc", "abc-", "Abc", "a_b", "a b", "a--b", strings.Repeat("a", 33), "google", "apple", "oidc", "social", "callback", "test",
		"a/b", "a.b", "a\x00b", "é-é-é", "../x",
	} {
		if idpstore.Slug(bad) {
			t.Errorf("%q accepted as a slug", bad)
		}
	}
	if !idpstore.ValidKey("google") || !idpstore.ValidKey("apple") || idpstore.Valid("corp") {
		t.Error("Valid and ValidKey")
	}
	if idpstore.TypeOf("google") != "google" || idpstore.TypeOf("apple") != "apple" || idpstore.TypeOf("corp") != "oidc" {
		t.Error("TypeOf")
	}
	s := idpstore.NewStore(newPool(t), box(t, 0))
	for _, bad := range []string{"google2x ", "Corp", "oidc", "test"} {
		c := entra()
		c.Provider = bad
		if err := s.Put(ctx, "acme", c); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("Put %q: %v", bad, err)
		}
	}
}

func TestIssuerRules(t *testing.T) {
	for _, ok := range []string{
		"https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
		"https://acme.okta.com", "https://acme.okta.com/oauth2/default", "https://kc.example.com/realms/acme", "https://idp.example.com:8443",
	} {
		if err := idpstore.CheckIssuer(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for name, bad := range map[string]string{
		"empty":         "",
		"no scheme":     "idp.example.com",
		"ftp":           "ftp://idp.example.com",
		"trailing /":    "https://idp.example.com/",
		"query":         "https://idp.example.com?x=1",
		"empty query":   "https://idp.example.com/?",
		"fragment":      "https://idp.example.com#x",
		"user info":     "https://user:pw@idp.example.com",
		"no host":       "https:///realms/a",
		"space":         "https://idp.example.com/a b",
		"control":       "https://idp.example.com/a\x01",
		"non ascii":     "https://idp.example.com/é",
		"template":      "https://login.microsoftonline.com/{tenantid}/v2.0",
		"common":        "https://login.microsoftonline.com/common/v2.0",
		"organizations": "https://login.microsoftonline.com/organizations/v2.0",
		"consumers":     "https://login.microsoftonline.com/Consumers/v2.0",
		"sts common":    "https://sts.windows.net/common",
		"too long":      "https://idp.example.com/" + strings.Repeat("a", 512),
		"opaque":        "https:idp.example.com",
	} {
		err := idpstore.CheckIssuer(bad)
		if !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
		if err != nil && bad != "" && strings.Contains(err.Error(), "user:pw") {
			t.Errorf("%s: the error repeats the value: %v", name, err)
		}
	}
	// The error for Microsoft says what to use.
	if err := idpstore.CheckIssuer("https://login.microsoftonline.com/common/v2.0"); err == nil || !strings.Contains(err.Error(), "tenant id") {
		t.Errorf("Microsoft message: %v", err)
	}
}

func TestGenericSettingsAreChecked(t *testing.T) {
	s := idpstore.NewStore(newPool(t), box(t, 0))
	for name, mutate := range map[string]func(*idpstore.Config){
		"no issuer":           func(c *idpstore.Config) { c.Issuer = "" },
		"no secret ever":      func(c *idpstore.Config) { c.ClientSecret = nil },
		"apple fields":        func(c *idpstore.Config) { c.TeamID = "TEAM123456" },
		"private key":         func(c *idpstore.Config) { c.PrivateKey = []byte("x") },
		"additional ids":      func(c *idpstore.Config) { c.AdditionalClientIDs = []string{"a"} },
		"scope with space":    func(c *idpstore.Config) { c.Scopes = []string{"a b"} },
		"scope with quote":    func(c *idpstore.Config) { c.Scopes = []string{`a"b`} },
		"scope twice":         func(c *idpstore.Config) { c.Scopes = []string{"a", "a"} },
		"too many scopes":     func(c *idpstore.Config) { c.Scopes = strings.Fields("a b c d e f g h i j k") },
		"label control":       func(c *idpstore.Config) { c.ButtonLabel = "a\nb" },
		"label padded":        func(c *idpstore.Config) { c.ButtonLabel = " a" },
		"label long":          func(c *idpstore.Config) { c.ButtonLabel = strings.Repeat("é", 41) },
		"trust unknown":       func(c *idpstore.Config) { c.EmailTrust = "always" },
		"trust without list":  func(c *idpstore.Config) { c.EmailTrust = "allowed_domains" },
		"link without list":   func(c *idpstore.Config) { c.LinkByEmail = true },
		"role that is absent": func(c *idpstore.Config) { c.DefaultRoles = []string{"nobody"} },
	} {
		c := entra()
		mutate(&c)
		if err := s.Put(ctx, "acme", c); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The two with a list are fine, and the fixed providers have none of these.
	c := entra()
	c.AllowedDomains, c.LinkByEmail, c.EmailTrust = []string{"acme.example"}, true, "allowed_domains"
	if err := s.Put(ctx, "acme", c); err != nil {
		t.Errorf("link with a list: %v", err)
	}
	g := google()
	for name, mutate := range map[string]func(*idpstore.Config){
		"issuer":      func(c *idpstore.Config) { c.Issuer = "https://x.example" },
		"scopes":      func(c *idpstore.Config) { c.Scopes = []string{"a"} },
		"label":       func(c *idpstore.Config) { c.ButtonLabel = "a" },
		"link":        func(c *idpstore.Config) { c.LinkByEmail = true },
		"email trust": func(c *idpstore.Config) { c.EmailTrust = "allowed_domains" },
	} {
		c := g
		mutate(&c)
		if err := s.Put(ctx, "acme", c); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("google with %s: %v", name, err)
		}
	}
	if err := s.Put(ctx, "acme", idpstore.Config{Provider: "google", ClientID: "id", ClientSecret: []byte("s"), EmailTrust: "claim"}); err != nil {
		t.Errorf("google with the default trust: %v", err)
	}
}

func TestIssuerFollowsTheOutboundPolicy(t *testing.T) {
	pool := newPool(t)
	for name, tc := range map[string]struct {
		policy *egress.Policy
		issuer string
		ok     bool
	}{
		"no policy, public":            {nil, "https://idp.example.com", true},
		"no policy, localhost":         {nil, "https://localhost", false},
		"no policy, internal name":     {nil, "https://idp.corp.internal", false},
		"no policy, odd port":          {nil, "https://idp.example.com:8443", false},
		"no policy, http":              {nil, "http://idp.example.com", false},
		"no policy, loopback http":     {nil, "http://127.0.0.1:9000", false},
		"host is listed":               {policy(t, "idp.corp.internal", false), "https://idp.corp.internal", true},
		"host and port are listed":     {policy(t, "idp.example.com:8443", false), "https://idp.example.com:8443", true},
		"another port is not":          {policy(t, "idp.example.com:8443", false), "https://idp.example.com:9443", false},
		"loopback flag allows http":    {policy(t, "", true), "http://127.0.0.1:9000", true},
		"loopback flag, other http":    {policy(t, "", true), "http://idp.example.com", false},
		"loopback flag, https is free": {policy(t, "", true), "https://idp.example.com", true},
	} {
		s := idpstore.NewStore(pool, box(t, 0)).WithOutbound(tc.policy)
		c := entra()
		c.Issuer = tc.issuer
		err := s.Put(ctx, "acme", c)
		if tc.ok != (err == nil) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: not an invalid request: %v", name, err)
		}
	}
}

func policy(t *testing.T, entry string, loopback bool) *egress.Policy {
	t.Helper()
	var entries []string
	if entry != "" {
		entries = []string{entry}
	}
	p, err := egress.ParsePolicy(entries, loopback)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTenantHasAtMostTenGenericProviders(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	for i := range idpstore.MaxGenericProviders {
		c := entra()
		c.Provider = fmt.Sprintf("corp-%d", i)
		if err := s.Put(ctx, "acme", c); err != nil {
			t.Fatalf("provider %d: %v", i, err)
		}
	}
	c := entra()
	c.Provider = "one-too-many"
	if err := s.Put(ctx, "acme", c); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("the eleventh: %v", err)
	}
	// Changing one of the ten, Google and another tenant are not affected.
	c.Provider = "corp-3"
	if err := s.Put(ctx, "acme", c); err != nil {
		t.Errorf("replace: %v", err)
	}
	if err := s.Put(ctx, "acme", google()); err != nil {
		t.Errorf("google: %v", err)
	}
	c.Provider = "corp-0"
	if err := s.Put(ctx, "globex", c); err != nil {
		t.Errorf("other tenant: %v", err)
	}
	// Deleting one makes room.
	if err := s.Delete(ctx, "acme", "corp-9"); err != nil {
		t.Fatal(err)
	}
	c.Provider = "one-more"
	if err := s.Put(ctx, "acme", c); err != nil {
		t.Errorf("after a delete: %v", err)
	}
}

func TestIssuerCannotChangeWhileIdentitiesExist(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	if err := s.Put(ctx, "acme", entra()); err != nil {
		t.Fatal(err)
	}
	next := entra()
	next.Issuer = "https://login.microsoftonline.com/99999999-2222-3333-4444-555555555555/v2.0"
	next.ClientSecret = []byte("a new secret")
	// Nobody has signed in: the issuer may change.
	if err := s.Put(ctx, "acme", next); err != nil {
		t.Fatalf("before any identity: %v", err)
	}
	u, err := dbgen.New(pool).CreateSocialUser(ctx, dbgen.CreateSocialUserParams{TenantID: "acme", Email: pgText("ada@acme.example"), Name: "Ada"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dbgen.New(pool).InsertIdentity(ctx, dbgen.InsertIdentityParams{TenantID: "acme", UserID: u.ID, Provider: "corp-entra", Subject: "sub-1"}); err != nil {
		t.Fatal(err)
	}
	back := entra()
	if err := s.Put(ctx, "acme", back); !errors.Is(err, directory.ErrExists) {
		t.Errorf("issuer changed with an identity: %v", err)
	}
	// Everything else may change, and a write with the same issuer is fine.
	next.ButtonLabel = "Staff"
	if err := s.Put(ctx, "acme", next); err != nil {
		t.Errorf("same issuer: %v", err)
	}
}

func TestGenericProviderOfTheFile(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	q := dbgen.New(pool)
	c := entra()
	c.LinkByEmail, c.AllowedDomains = true, []string{"acme.example"}
	action, err := s.Define(ctx, q, "acme", c)
	if err != nil || action != "created" {
		t.Fatalf("Define: %q %v", action, err)
	}
	if action, err := s.Define(ctx, q, "acme", c); err != nil || action != "" {
		t.Errorf("same again: %q %v", action, err)
	}
	c.ButtonLabel = "Other"
	if action, err := s.Define(ctx, q, "acme", c); err != nil || action != "updated" {
		t.Errorf("changed: %q %v", action, err)
	}
	if err := s.Put(ctx, "acme", c); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("the API over a locked provider: %v", err)
	}
	got, _ := s.Get(ctx, "acme", "corp-entra")
	if !got.Locked || !got.LinkByEmail || got.ButtonLabel != "Other" {
		t.Errorf("Get: %+v", got)
	}
	noSecret := c
	noSecret.ClientSecret = nil
	if _, err := s.Define(ctx, q, "acme", noSecret); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("the file without a secret: %v", err)
	}
}

func TestDatabaseRefusesBadKeys(t *testing.T) {
	pool := newPool(t)
	for name, key := range map[string]string{"upper": "Corp", "short": "ab", "reserved": "oidc", "double hyphen": "a--b", "path": "a/b", "unicode": "çorp"} {
		_, err := pool.Exec(ctx, "INSERT INTO identity_providers (tenant_id, provider, client_id, issuer) VALUES ('acme', $1, 'id', 'https://x.example')", key)
		if err == nil {
			t.Errorf("%s: the table accepted %q", name, key)
		}
	}
	if _, err := pool.Exec(ctx, "INSERT INTO identity_providers (tenant_id, provider, client_id) VALUES ('acme', 'corp', 'id')"); err == nil {
		t.Error("a generic provider without an issuer")
	}
	if _, err := pool.Exec(ctx, "INSERT INTO identity_providers (tenant_id, provider, client_id, issuer, email_trust) VALUES ('acme', 'corp', 'id', 'https://x.example', 'always')"); err == nil {
		t.Error("an email trust that is not known")
	}
	if _, err := pool.Exec(ctx, "INSERT INTO identity_providers (tenant_id, provider, client_id, issuer) VALUES ('acme', 'corp', 'id', 'https://x.example')"); err != nil {
		t.Errorf("a generic provider: %v", err)
	}
}

func pgText(s string) pgtype.Text { return pgtype.Text{String: s, Valid: true} }
