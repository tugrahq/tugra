package declarative_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/declarative"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/saml/samltest"
)

func idpStore(t *testing.T, pool *pgxpool.Pool) *idpstore.Store {
	t.Helper()
	box, err := encrypt.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return idpstore.NewStore(pool, box)
}

func p8(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

const withProviders = `version: 1
tenants:
  - id: acme
    name: Acme
    identity_providers:
      google:
        client_id: acme.apps.example
        client_secret: ${G}
        allow_sign_up: true
        additional_client_ids: [android.apps.example]
      apple:
        enabled: false
        client_id: com.acme.services
        team_id: TEAM123456
        key_id: KEY1234567
        private_key: ${file:/run/secrets/apple.p8}
        additional_client_ids:
          - com.acme.app
`

func providerEnv(t *testing.T) declarative.Env {
	return env(map[string]string{"G": secret("google"), "G2": secret("google-two")},
		map[string]string{"/run/secrets/apple.p8": p8(t)})
}

func TestIdentityProvidersAreParsed(t *testing.T) {
	f, err := declarative.Parse([]byte(withProviders), providerEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	got := f.Tenants[0].IdentityProviders
	if len(got) != 2 || got[0].Provider != "google" || got[1].Provider != "apple" {
		t.Fatalf("providers: %+v", got)
	}
	g, a := got[0], got[1]
	if !slices.Equal(g.AdditionalClientIDs, []string{"android.apps.example"}) || !slices.Equal(a.AdditionalClientIDs, []string{"com.acme.app"}) {
		t.Errorf("additional client ids: %v, %v", g.AdditionalClientIDs, a.AdditionalClientIDs)
	}
	if !g.Enabled || !g.AllowSignUp || g.ClientID != "acme.apps.example" || g.Secret.Reveal() != secret("google") {
		t.Errorf("google: %+v", g)
	}
	if a.Enabled || a.AllowSignUp || a.TeamID != "TEAM123456" || a.KeyID != "KEY1234567" || !strings.Contains(a.Secret.Reveal(), "PRIVATE KEY") {
		t.Errorf("apple: %+v", a)
	}
	// The secrets do not show when the file is printed.
	if out := strings.Join([]string{g.Secret.String(), a.Secret.String()}, " "); strings.Contains(out, "SECRET-") || strings.Contains(out, "PRIVATE") {
		t.Errorf("printed: %s", out)
	}
}

func TestWrongIdentityProviderBlocks(t *testing.T) {
	key := strings.ReplaceAll(strings.TrimSpace(p8(t)), "\n", "\\n")
	for name, c := range map[string]struct{ block, want string }{
		"no client id":      {"google: {client_secret: s}", "client_id"},
		"no secret":         {"google: {client_id: a.b}", "client_secret is required"},
		"apple no key":      {"apple: {client_id: a.b, team_id: TEAM123456, key_id: KEY1234567}", "private_key is required"},
		"apple no team":     {"apple: {client_id: a.b, key_id: KEY1234567, private_key: \"" + key + "\"}", "team_id"},
		"apple bad key id":  {"apple: {client_id: a.b, team_id: TEAM123456, key_id: 'bad id', private_key: \"" + key + "\"}", "key_id"},
		"apple bad key":     {"apple: {client_id: a.b, team_id: TEAM123456, key_id: KEY1234567, private_key: not-a-key}", "private_key is not valid"},
		"google apple keys": {"google: {client_id: a.b, client_secret: s, team_id: TEAM123456}", "team_id"},
		"apple secret":      {"apple: {client_id: a.b, team_id: TEAM123456, key_id: KEY1234567, client_secret: s}", "client_secret"},
		"unknown provider":  {"gitlab: {client_id: a.b, client_secret: s}", "gitlab"},
		"unknown key":       {"google: {client_id: a.b, client_secret: s, issuer: https://evil.example}", "issuer"},
		"url":               {"google: {client_id: a.b, client_secret: s, token_url: https://evil.example}", "token_url"},
		"null block":        {"google:", ""},
		"enabled not bool":  {"google: {client_id: a.b, client_secret: s, enabled: maybe}", "line 5"},
	} {
		_, err := declarative.Parse([]byte("version: 1\ntenants:\n  - id: acme\n    identity_providers:\n      "+c.block+"\n"), providerEnv(t))
		if c.want == "" {
			continue // a block with no content is as if it were not there
		}
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "PRIVATE KEY") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The system realm has no providers.
	_, err := declarative.Parse([]byte("version: 1\nsystem:\n  identity_providers:\n    google: {client_id: a.b, client_secret: s}\n"), declarative.Env{})
	if err == nil || !strings.Contains(err.Error(), "identity_providers") {
		t.Errorf("system realm: %v", err)
	}
	// A reference that is not set is an error that names the variable, not a value.
	_, err = declarative.Parse([]byte("version: 1\ntenants:\n  - id: acme\n    identity_providers:\n      google: {client_id: a.b, client_secret: '${NOT_SET}'}\n"), providerEnv(t))
	if err == nil || !strings.Contains(err.Error(), "NOT_SET") || !strings.Contains(err.Error(), "line 5") {
		t.Errorf("missing secret: %v", err)
	}
	// A secret never shows in the error, even where it is in a wrong place.
	_, err = declarative.Parse([]byte("version: 1\ntenants:\n  - id: acme\n    identity_providers:\n      google: {client_id: '${G}', client_secret: '${G}', enabled: '${G}'}\n"), providerEnv(t))
	if err == nil || strings.Contains(err.Error(), secret("google")) {
		t.Errorf("secret in error: %v", err)
	}
	// The line of a wrong block is in the message.
	_, err = declarative.Parse([]byte("version: 1\ntenants:\n  - id: acme\n    identity_providers:\n      google:\n        client_id: a.b\n"), declarative.Env{})
	if err == nil || !strings.Contains(err.Error(), "line 5: tenants[0] (acme).identity_providers.google: client_secret is required") {
		t.Errorf("line: %v", err)
	}
}

func TestIdentityProviderBlocksAreAppliedAndLocked(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	store := idpStore(t, pool)
	apply := func(yaml string, e declarative.Env) declarative.Result {
		t.Helper()
		f, err := declarative.Parse([]byte(yaml), e)
		if err != nil {
			t.Fatal(err)
		}
		r, err := declarative.Apply(ctx, pool, f, mailStore(t, pool), store, audit.NewRecorder(pool, quiet), quiet)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	e := providerEnv(t)
	noBlocks := "version: 1\ntenants:\n  - id: acme\n    name: Acme\n"

	// What the API wrote before is replaced, and a new provider is created.
	apply(noBlocks, e)
	if err := store.Put(ctx, "acme", idpstore.Config{Provider: "google", ClientID: "api.apps.example", ClientSecret: []byte("api-secret")}); err != nil {
		t.Fatal(err)
	}
	r := apply(withProviders, e)
	if got := actions(r); !slices.Equal(got, []string{"claimed idp google", "created idp apple"}) {
		t.Fatalf("changes = %v", got)
	}
	g, err := store.Effective(ctx, "acme", "google")
	if err != nil || g.ClientID != "acme.apps.example" || string(g.ClientSecret) != secret("google") || !g.Enabled || !g.AllowSignUp {
		t.Fatalf("google: %+v %v", g, err)
	}
	a, err := store.Get(ctx, "acme", "apple")
	if err != nil || a.Enabled || !a.Locked || !a.PrivateKeySet || a.TeamID != "TEAM123456" {
		t.Fatalf("apple: %+v %v", a, err)
	}
	// The API cannot change or remove them.
	for _, p := range []string{"google", "apple"} {
		other := idpstore.Config{Provider: p, ClientID: "x.y", ClientSecret: []byte("s")}
		if p == "apple" {
			other = idpstore.Config{Provider: p, ClientID: "x.y", TeamID: "TEAM123456", KeyID: "KEY1234567", PrivateKey: []byte(p8(t))}
		}
		if err := store.Put(ctx, "acme", other); !errors.Is(err, directory.ErrManaged) {
			t.Errorf("put %s: %v", p, err)
		}
		if err := store.Delete(ctx, "acme", p); !errors.Is(err, directory.ErrManaged) {
			t.Errorf("delete %s: %v", p, err)
		}
	}
	if r = apply(withProviders, e); len(r.Changes) != 0 {
		t.Errorf("applying twice changes %v", actions(r))
	}

	// A new secret in the environment updates the stored one.
	r = apply(strings.Replace(withProviders, "${G}", "${G2}", 1), e)
	if got := actions(r); !slices.Equal(got, []string{"updated idp google"}) {
		t.Fatalf("new secret: %v", got)
	}
	if g, _ = store.Effective(ctx, "acme", "google"); string(g.ClientSecret) != secret("google-two") {
		t.Error("the secret was not replaced")
	}
	// So does another setting.
	r = apply(strings.Replace(withProviders, "allow_sign_up: true", "allow_sign_up: false", 1), e)
	if got := actions(r); !slices.Equal(got, []string{"updated idp google"}) {
		t.Fatalf("setting: %v", got)
	}

	// One block that leaves the file is released and stays; the other stays owned.
	oneBlock := withProviders[:strings.Index(withProviders, "      apple:")]
	r = apply(oneBlock, e)
	if got := actions(r); !slices.Equal(got, []string{"updated idp google", "released idp apple"}) {
		t.Fatalf("release: %v", got)
	}
	if a, err = store.Get(ctx, "acme", "apple"); err != nil || a.Locked || a.ClientID != "com.acme.services" {
		t.Fatalf("released: %+v %v", a, err)
	}
	if err := store.Delete(ctx, "acme", "apple"); err != nil {
		t.Errorf("deleting a released provider: %v", err)
	}
	// Without any block the other one is released too.
	r = apply(noBlocks, e)
	if got := actions(r); !slices.Equal(got, []string{"released idp google"}) {
		t.Fatalf("release all: %v", got)
	}
	if g, err := store.Get(ctx, "acme", "google"); err != nil || g.Locked || g.ClientID != "acme.apps.example" {
		t.Fatalf("released: %+v %v", g, err)
	}

	// The changes are in the audit log with the kind idp and no secret.
	events, err := audit.List(ctx, pool, "acme", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ev := range events {
		if ev.Target.Type == "idp" {
			seen[ev.Action+" "+ev.Target.ID] = true
		}
	}
	for _, want := range []string{"config.claim google", "config.create apple", "config.update google", "config.release apple", "config.release google"} {
		if !seen[want] {
			t.Errorf("no event %q in %v", want, seen)
		}
	}
}

func TestAnIdentityProviderThatFailsAppliesNothing(t *testing.T) {
	// A block that the store refuses at apply time rolls the whole file back.
	ctx := context.Background()
	pool := newPool(t)
	f, err := declarative.Parse([]byte(withProviders), providerEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	f.Tenants[0].IdentityProviders[1].Secret = declarative.Secret("not a key")
	if _, err := declarative.Apply(ctx, pool, f, mailStore(t, pool), idpStore(t, pool), nil, quiet); err == nil || strings.Contains(err.Error(), "not a key") {
		t.Fatalf("apply: %v", err)
	}
	if got, _ := idpStore(t, pool).List(ctx, "acme"); len(got) != 0 {
		t.Errorf("a failed apply left %v", got)
	}
}

func TestIdentityProviderPolicyInTheFile(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	store := idpStore(t, pool)
	e := providerEnv(t)
	file := func(roles, domains string) string {
		return "version: 1\ntenants:\n  - id: acme\n    name: Acme\n    roles:\n      - id: member\n        name: Member\n    identity_providers:\n      google:\n        client_id: acme.apps.example\n        client_secret: ${G}\n        allow_sign_up: true\n" +
			"        default_roles: " + roles + "\n        allowed_domains: " + domains + "\n"
	}
	apply := func(yaml string) error {
		t.Helper()
		f, err := declarative.Parse([]byte(yaml), e)
		if err != nil {
			return err
		}
		_, err = declarative.Apply(ctx, pool, f, mailStore(t, pool), store, audit.NewRecorder(pool, quiet), quiet)
		return err
	}
	// A role of the same file counts, and the lists are stored.
	if err := apply(file("[member]", "[acme.example]")); err != nil {
		t.Fatal(err)
	}
	g, err := store.Effective(ctx, "acme", "google")
	if err != nil || !slices.Equal(g.DefaultRoles, []string{"member"}) || !slices.Equal(g.AllowedDomains, []string{"acme.example"}) {
		t.Fatalf("google: %+v %v", g, err)
	}
	// A change of a list is a change.
	if err := apply(file("[member]", "[acme.example, other.example]")); err != nil {
		t.Fatal(err)
	}
	if g, _ = store.Effective(ctx, "acme", "google"); len(g.AllowedDomains) != 2 {
		t.Errorf("allowed_domains = %v", g.AllowedDomains)
	}
	// A role that does not exist stops the apply, and so does a wrong domain.
	if err := apply(file("[ghost]", "[acme.example]")); err == nil || !strings.Contains(err.Error(), `the role "ghost" does not exist`) {
		t.Errorf("unknown role: %v", err)
	}
	if err := apply(file("[member]", "[Acme.Example]")); err == nil || !strings.Contains(err.Error(), "allowed_domains") {
		t.Errorf("upper case domain: %v", err)
	}
	if g, _ = store.Effective(ctx, "acme", "google"); !slices.Equal(g.DefaultRoles, []string{"member"}) || len(g.AllowedDomains) != 2 {
		t.Errorf("a refused file changed the settings: %+v", g)
	}
}

const withOIDC = `version: 1
tenants:
  - id: acme
    name: Acme
    identity_providers:
      oidc:
        corp-entra:
          issuer: https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0
          client_id: entra-app
          client_secret: ${G}
          scopes: [offline_access]
          button_label: Acme staff
          allow_sign_up: true
          link_by_email: true
          email_trust: allowed_domains
          allowed_domains: [acme.example]
        keycloak:
          enabled: false
          issuer: https://kc.example.com/realms/acme
          client_id: tugra
          client_secret: ${G2}
`

func TestGenericProvidersOfTheFile(t *testing.T) {
	ctx := context.Background()
	f, err := declarative.Parse([]byte(withOIDC), providerEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	got := f.Tenants[0].IdentityProviders
	if len(got) != 2 || got[0].Provider != "corp-entra" || got[1].Provider != "keycloak" {
		t.Fatalf("providers (sorted by slug): %+v", got)
	}
	if e := got[0]; !e.Enabled || !e.LinkByEmail || e.EmailTrust != "allowed_domains" || e.ButtonLabel != "Acme staff" || e.Secret.Reveal() != secret("google") || strings.Contains(e.Secret.String(), "SECRET-") {
		t.Errorf("corp-entra: %+v", e)
	}
	if got[1].Enabled {
		t.Errorf("keycloak is on: %+v", got[1])
	}

	pool := newPool(t)
	store := idpStore(t, pool)
	apply := func(f declarative.File) declarative.Result {
		t.Helper()
		r, err := declarative.Apply(ctx, pool, f, mailStore(t, pool), store, audit.NewRecorder(pool, quiet), quiet)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if got := actions(apply(f)); !slices.Equal(got, []string{"created tenant acme", "created idp corp-entra", "created idp keycloak"}) {
		t.Fatalf("changes = %v", got)
	}
	e, err := store.Effective(ctx, "acme", "corp-entra")
	if err != nil || e.Issuer == "" || !e.LinkByEmail || string(e.ClientSecret) != secret("google") || e.EmailTrust != "allowed_domains" {
		t.Fatalf("corp-entra: %+v %v", e, err)
	}
	if s, err := store.Get(ctx, "acme", "keycloak"); err != nil || !s.Locked || s.Enabled {
		t.Errorf("keycloak: %+v %v", s, err)
	}
	if err := store.Delete(ctx, "acme", "keycloak"); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("delete: %v", err)
	}
	if got := apply(f); len(got.Changes) != 0 {
		t.Errorf("applying twice: %v", actions(got))
	}
	// A block that leaves the file is released and stays.
	f2, err := declarative.Parse([]byte(withOIDC[:strings.Index(withOIDC, "        keycloak:")]), providerEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := actions(apply(f2)); !slices.Equal(got, []string{"released idp keycloak"}) {
		t.Errorf("release: %v", got)
	}
	if s, err := store.Get(ctx, "acme", "keycloak"); err != nil || s.Locked {
		t.Errorf("released: %+v %v", s, err)
	}
}

func TestWrongGenericProviderBlocks(t *testing.T) {
	const head = "version: 1\ntenants:\n  - id: acme\n    identity_providers:\n      oidc:\n"
	for name, c := range map[string]struct{ block, want string }{
		"bad slug":        {"        Corp: {issuer: 'https://a.example', client_id: a, client_secret: s}\n", "not a slug"},
		"reserved slug":   {"        google: {issuer: 'https://a.example', client_id: a, client_secret: s}\n", "not a slug"},
		"no issuer":       {"        corp: {client_id: a, client_secret: s}\n", "issuer"},
		"no secret":       {"        corp: {issuer: 'https://a.example', client_id: a}\n", "client_secret is required"},
		"common":          {"        corp: {issuer: 'https://login.microsoftonline.com/common/v2.0', client_id: a, client_secret: s}\n", "multi-tenant"},
		"link no domains": {"        corp: {issuer: 'https://a.example', client_id: a, client_secret: s, link_by_email: true}\n", "allowed_domains"},
		"unknown key":     {"        corp: {issuer: 'https://a.example', client_id: a, client_secret: s, token_url: 'https://evil.example'}\n", "token_url"},
		"empty block":     {"        corp:\n", "empty"},
	} {
		_, err := declarative.Parse([]byte(head+c.block), providerEnv(t))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMicrosoftAndGitHubBlocks(t *testing.T) {
	parse := func(block string) (declarative.File, error) {
		return declarative.Parse([]byte("version: 1\ntenants:\n  - id: acme\n    identity_providers:\n      "+block+"\n"), providerEnv(t))
	}
	f, err := parse("microsoft: {client_id: 00000000-0000-0000-0000-000000000000, client_secret: s, tenant: organizations, allowed_domains: [acme.example]}\n      github: {client_id: Iv1.abc, client_secret: s2}")
	if err != nil {
		t.Fatal(err)
	}
	got := f.Tenants[0].IdentityProviders
	if len(got) != 2 || got[0].Provider != "microsoft" || got[0].MicrosoftTenant != "organizations" || got[0].Secret.Reveal() != "s" || got[1].Provider != "github" || got[1].Secret.Reveal() != "s2" {
		t.Fatalf("providers: %+v", got)
	}
	for name, c := range map[string]struct{ block, want string }{
		"microsoft without tenant":    {"microsoft: {client_id: a, client_secret: s, allowed_domains: [a.example]}", "microsoft_tenant"},
		"microsoft common no domains": {"microsoft: {client_id: a, client_secret: s, tenant: common}", "allowed_domains"},
		"microsoft bad tenant":        {"microsoft: {client_id: a, client_secret: s, tenant: contoso.com}", "microsoft_tenant"},
		"microsoft no secret":         {"microsoft: {client_id: a, tenant: consumers}", "client_secret is required"},
		"github no secret":            {"github: {client_id: a}", "client_secret is required"},
		"github tenant":               {"github: {client_id: a, client_secret: s, tenant: common}", "tenant"},
	} {
		if _, err := parse(c.block); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func samlFile(t *testing.T, extra string) (declarative.File, error) {
	t.Helper()
	i := samltest.New(t, "https://idp.example.com/entity")
	i.SSOURL = "https://idp.example.com/sso"
	xml, _ := json.Marshal(i.MetadataXML())
	src := "version: 1\ntenants:\n  - id: acme\n    name: Acme\n    identity_providers:\n      saml:\n        okta:\n" +
		"          entity_id: https://id.example.com/t/acme/saml/okta/metadata\n          metadata_xml: " + string(xml) + "\n" +
		"          button_label: Okta\n          allow_sign_up: true\n          email_attribute: mail\n" + extra
	return declarative.Parse([]byte(src), providerEnv(t))
}

func TestSAMLProviderOfTheFile(t *testing.T) {
	ctx := context.Background()
	f, err := samlFile(t, "")
	if err != nil {
		t.Fatal(err)
	}
	got := f.Tenants[0].IdentityProviders
	if len(got) != 1 || got[0].Provider != "okta" || got[0].SAML == nil || got[0].SAML.EmailAttribute != "mail" || got[0].ClientID == "" || !got[0].Enabled {
		t.Fatalf("providers: %+v", got)
	}
	pool := newPool(t)
	store := idpStore(t, pool)
	apply := func(f declarative.File) declarative.Result {
		t.Helper()
		r, err := declarative.Apply(ctx, pool, f, mailStore(t, pool), store, audit.NewRecorder(pool, quiet), quiet)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if got := actions(apply(f)); !slices.Equal(got, []string{"created tenant acme", "created idp okta"}) {
		t.Fatalf("changes = %v", got)
	}
	s, err := store.Get(ctx, "acme", "okta")
	if err != nil || s.Type != "saml" || !s.Locked || s.Issuer != "https://idp.example.com/entity" || len(s.Certificates) != 1 {
		t.Fatalf("okta: %+v %v", s, err)
	}
	if got := apply(f); len(got.Changes) != 0 {
		t.Errorf("applying twice: %v", actions(got))
	}
}

func TestWrongSAMLBlocks(t *testing.T) {
	for name, c := range map[string]struct{ extra, want string }{
		"unknown key": {"          sso_url: https://evil.example.com\n", "sso_url"},
		"link":        {"          link_by_email: true\n", "allowed_domains"},
		"trust":       {"          email_trust: always\n", "email_trust"},
	} {
		if _, err := samlFile(t, c.extra); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	const head = "version: 1\ntenants:\n  - id: acme\n    identity_providers:\n      saml:\n"
	for name, c := range map[string]struct{ block, want string }{
		"empty block": {"        okta:\n", "empty"},
		"bad slug":    {"        Okta: {entity_id: 'https://a.example/sp', metadata_url: 'https://a.example/m'}\n", "not a slug"},
		"no metadata": {"        okta: {entity_id: 'https://a.example/sp'}\n", "metadata"},
		"no entity":   {"        okta: {metadata_url: 'https://a.example/m'}\n", "entity"},
	} {
		if _, err := declarative.Parse([]byte(head+c.block), providerEnv(t)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
