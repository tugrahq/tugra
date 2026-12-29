package idpstore_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/saml/samltest"
)

const (
	samlEntity = "https://idp.example.com/entity"
	spEntity   = "https://id.example.com/t/acme/saml/okta/metadata"
)

func samlIdP(t *testing.T) *samltest.IdP {
	t.Helper()
	i := samltest.New(t, samlEntity)
	i.SSOURL = "https://idp.example.com/sso"
	return i
}

func samlConfig(i *samltest.IdP) idpstore.Config {
	return idpstore.Config{Provider: "okta", ClientID: spEntity, Enabled: true, ButtonLabel: "Okta", SAML: &idpstore.SAML{MetadataXML: i.MetadataXML()}}
}

// samlServer serves a document that the test can change, and counts the requests.
type samlServer struct {
	*httptest.Server
	doc  atomic.Value
	hits atomic.Int32
	code atomic.Int32
}

func newSAMLServer(t *testing.T, doc string) *samlServer {
	t.Helper()
	s := &samlServer{}
	s.doc.Store(doc)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		if c := s.code.Load(); c != 0 {
			http.Error(w, "no", int(c))
			return
		}
		_, _ = io.WriteString(w, s.doc.Load().(string))
	}))
	t.Cleanup(s.Close)
	return s
}

func samlStore(t *testing.T) (*idpstore.Store, *pgxpool.Pool) {
	t.Helper()
	loopback, err := egress.ParsePolicy(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	pool := newPool(t)
	return idpstore.NewStore(pool, box(t, 0)).WithOutbound(loopback).WithSAML(saml.NewFetcher(loopback, nil, nil)), pool
}

func TestSAMLProviderRoundTrip(t *testing.T) {
	s, _ := samlStore(t)
	i := samlIdP(t)
	if err := s.Put(ctx, "acme", samlConfig(i)); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, "acme", "okta")
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != "saml" || got.SAML == nil || got.Issuer != samlEntity || got.ClientID != spEntity || got.SAML.SSOURL != "https://idp.example.com/sso" ||
		len(got.Certificates) != 1 || len(got.Certificates[0].Fingerprint) != 64 || got.ClientSecretSet || got.PrivateKeySet ||
		got.SAML.MetadataURL != "" || got.SAML.FetchedAt.IsZero() {
		t.Errorf("Get: %+v %+v", got, got.SAML)
	}
	eff, err := s.Effective(ctx, "acme", "okta")
	if err != nil || eff.SAML == nil || len(eff.SAML.Certificates) != 1 || eff.SAML.Expired(time.Now()) {
		t.Fatalf("Effective: %+v %v", eff, err)
	}
	if certs, err := eff.SAML.Parsed(); err != nil || len(certs) != 1 {
		t.Errorf("Parsed: %v", err)
	}
	buttons, err := s.Buttons(ctx, "acme")
	if err != nil || len(buttons) != 1 || buttons[0].Key != "okta" || !buttons[0].SAML || buttons[0].Label != "Okta" {
		t.Errorf("Buttons: %+v %v", buttons, err)
	}
	// Left out, the metadata stays; the other settings change.
	again := samlConfig(i)
	again.SAML = &idpstore.SAML{SubjectAttribute: "corp:id", MetadataXML: i.MetadataXML()}
	again.Enabled = false
	if err := s.Put(ctx, "acme", again); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Get(ctx, "acme", "okta")
	if got.Enabled || got.SAML.SubjectAttribute != "corp:id" || got.Issuer != samlEntity || len(got.Certificates) != 1 {
		t.Errorf("after the second Put: %+v", got)
	}
	list, _ := s.List(ctx, "acme")
	if len(list) != 1 || list[0].Type != "saml" {
		t.Errorf("List: %+v", list)
	}
}

func TestSAMLProviderIsOfferedOnlyWithMetadata(t *testing.T) {
	s, pool := samlStore(t)
	if err := s.Put(ctx, "acme", samlConfig(samlIdP(t))); err != nil {
		t.Fatal(err)
	}
	if names, _ := s.Enabled(ctx, "acme"); len(names) != 1 {
		t.Fatalf("offered %v", names)
	}
	for _, q := range []string{
		`UPDATE identity_providers SET saml_certs = '{}'`,
		`UPDATE identity_providers SET saml_certs = '{x}', saml_sso_url = ''`,
		`UPDATE identity_providers SET saml_sso_url = 'https://x.example.com', enabled = false`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
		if names, _ := s.Enabled(ctx, "acme"); len(names) != 0 {
			t.Errorf("%s: offered %v", q, names)
		}
	}
}

func TestSAMLRefusals(t *testing.T) {
	s, _ := samlStore(t)
	i := samlIdP(t)
	bad := map[string]func(*idpstore.Config){
		"no metadata":      func(c *idpstore.Config) { c.SAML.MetadataXML = "" },
		"both":             func(c *idpstore.Config) { c.SAML.MetadataURL = "https://idp.example.com/m" },
		"garbage":          func(c *idpstore.Config) { c.SAML.MetadataXML = "<not-metadata/>" },
		"no entity id":     func(c *idpstore.Config) { c.ClientID = "" },
		"a secret":         func(c *idpstore.Config) { c.ClientSecret = []byte("x") },
		"an issuer":        func(c *idpstore.Config) { c.Issuer = "https://x.example.com" },
		"a long attribute": func(c *idpstore.Config) { c.SAML.EmailAttribute = strings.Repeat("a", 300) },
		"a control char":   func(c *idpstore.Config) { c.SAML.NameAttribute = "a\nb" },
		"a scope":          func(c *idpstore.Config) { c.Scopes = []string{"openid"} },
	}
	for name, mod := range bad {
		t.Run(name, func(t *testing.T) {
			c := samlConfig(i)
			mod(&c)
			if err := s.Put(ctx, "acme", c); err == nil {
				t.Error("accepted")
			} else if !errors.Is(err, directory.ErrInvalid) {
				var em *idpstore.ErrMetadata
				if !errors.As(err, &em) {
					t.Errorf("error %v", err)
				}
			}
		})
	}
	// A provider of another type does not become SAML under the same key.
	g := google()
	g.Provider = "okta"
	if err := s.Put(ctx, "acme", g); err == nil {
		t.Error("type change accepted")
	}
}

func TestSAMLWeakCertificates(t *testing.T) {
	s, pool := samlStore(t)
	weak := weakIdP(t, samlEntity)
	weak.SSOURL = "https://idp.example.com/sso"
	// A new provider with such a certificate is refused, pasted or fetched.
	pasted := samlConfig(weak)
	fetched := samlConfig(weak)
	fetched.SAML = &idpstore.SAML{MetadataURL: newSAMLServer(t, weak.MetadataXML()).URL}
	for name, c := range map[string]idpstore.Config{"pasted": pasted, "fetched": fetched} {
		err := s.Put(ctx, "acme", c)
		if !errors.Is(err, directory.ErrInvalid) || !strings.Contains(err.Error(), "2048 bits") {
			t.Errorf("%s: %v", name, err)
		}
	}
	define := func(c idpstore.Config) error {
		return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			_, err := s.Define(ctx, dbgen.New(tx), "acme", c)
			return err
		})
	}
	if err := define(pasted); err == nil {
		t.Error("the configuration file added a weak certificate")
	}
	// What an earlier release stored from the same source stays, so that the
	// server starts; replacing a good certificate with a weak one does not.
	if err := define(samlConfig(samlIdP(t))); err != nil {
		t.Fatal(err)
	}
	if err := define(pasted); err == nil {
		t.Error("a good certificate was replaced by a weak one")
	}
	if _, err := pool.Exec(ctx, `UPDATE identity_providers SET saml_certs = ARRAY[$1]`, base64.StdEncoding.EncodeToString(weak.Cert.Raw)); err != nil {
		t.Fatal(err)
	}
	if err := define(pasted); err != nil {
		t.Errorf("the server would not start: %v", err)
	}
}

func TestSAMLLimit(t *testing.T) {
	s, _ := samlStore(t)
	for n := 0; n < idpstore.MaxSAMLProviders; n++ {
		i := samltest.New(t, fmt.Sprintf("https://idp%d.example.com/e", n))
		i.SSOURL = "https://idp.example.com/sso"
		c := samlConfig(i)
		c.Provider = fmt.Sprintf("corp-%d", n)
		if err := s.Put(ctx, "acme", c); err != nil {
			t.Fatalf("%d: %v", n, err)
		}
	}
	c := samlConfig(samlIdP(t))
	c.Provider = "one-more"
	if err := s.Put(ctx, "acme", c); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("one more: %v", err)
	}
	// Another tenant has its own limit.
	if err := s.Put(ctx, "globex", c); err != nil {
		t.Errorf("globex: %v", err)
	}
}

func TestSAMLMetadataFromAnAddress(t *testing.T) {
	s, pool := samlStore(t)
	i := samlIdP(t)
	next := samltest.NewKey(t, samlEntity, false)
	srv := newSAMLServer(t, i.MetadataXML())
	var later atomic.Int64
	s.WithClock(func() time.Time { return time.Now().Add(time.Duration(later.Load()) * time.Second) })
	c := samlConfig(i)
	c.SAML = &idpstore.SAML{MetadataURL: srv.URL}
	if err := s.Put(ctx, "acme", c); err != nil {
		t.Fatal(err)
	}
	if srv.hits.Load() != 1 {
		t.Fatalf("%d fetches at the save", srv.hits.Load())
	}
	cfg, _ := s.Effective(ctx, "acme", "okta")
	if cfg.SAML.MetadataURL != srv.URL {
		t.Fatalf("address %q", cfg.SAML.MetadataURL)
	}
	// Fresh metadata is not fetched again.
	if _, err := s.RefreshSAML(ctx, "acme", cfg); err != nil || srv.hits.Load() != 1 {
		t.Fatalf("fresh: %v, %d fetches", err, srv.hits.Load())
	}
	// A Put reads the address again: the save is the check.
	if err := s.Put(ctx, "acme", c); err != nil || srv.hits.Load() != 2 {
		t.Errorf("second Put: %v, %d fetches", err, srv.hits.Load())
	}
	// Old metadata is fetched again, and has both keys after a rollover.
	srv.doc.Store(i.MetadataXML(next.Cert.Raw))
	later.Store(int64(13 * time.Hour / time.Second))
	got, err := s.RefreshSAML(ctx, "acme", cfg)
	if err != nil || len(got.SAML.Certificates) != 2 || srv.hits.Load() != 3 {
		t.Fatalf("refresh: %v %d certs %d fetches", err, len(got.SAML.Certificates), srv.hits.Load())
	}
	// A failure keeps the stored metadata, and is not repeated at once.
	srv.code.Store(500)
	later.Store(int64(26 * time.Hour / time.Second))
	_, err = s.RefreshSAML(ctx, "acme", got)
	var em *idpstore.ErrMetadata
	if !errors.As(err, &em) {
		t.Fatalf("error %v", err)
	}
	before := srv.hits.Load()
	if _, err := s.RefreshSAML(ctx, "acme", got); !errors.As(err, &em) || srv.hits.Load() != before {
		t.Errorf("a failed attempt was repeated: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT cardinality(saml_certs) FROM identity_providers WHERE provider = 'okta'`).Scan(&n); err != nil || n != 2 {
		t.Errorf("stored certificates %d, %v", n, err)
	}
	// Metadata of another entity is not this provider.
	srv.code.Store(0)
	other := samltest.New(t, "https://other.example.com/entity")
	other.SSOURL = "https://other.example.com/sso"
	srv.doc.Store(other.MetadataXML())
	later.Store(int64(40 * time.Hour / time.Second))
	if _, err := s.TestSAML(ctx, "acme", got); !errors.As(err, &em) {
		t.Errorf("another entity: %v", err)
	}
	// Pasted metadata has no address to test.
	pasted := samlConfig(i)
	pasted.Provider = "pasted"
	if err := s.Put(ctx, "acme", pasted); err != nil {
		t.Fatal(err)
	}
	pc, _ := s.Effective(ctx, "acme", "pasted")
	if _, err := s.TestSAML(ctx, "acme", pc); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("TestSAML of pasted metadata: %v", err)
	}
	if got, err := s.RefreshSAML(ctx, "acme", pc); err != nil || got.Issuer != samlEntity {
		t.Errorf("RefreshSAML of pasted metadata: %v", err)
	}
	// An address that is not allowed is refused at the save.
	blocked := samlConfig(i)
	blocked.Provider = "blocked"
	blocked.SAML = &idpstore.SAML{MetadataURL: "http://10.0.0.1/metadata"}
	strict, _ := egress.ParsePolicy(nil, false)
	if err := idpstore.NewStore(pool, box(t, 0)).WithOutbound(strict).WithSAML(saml.NewFetcher(strict, nil, nil)).Put(ctx, "acme", blocked); err == nil {
		t.Error("a private address was accepted")
	}
}

func TestSAMLAssertionRecords(t *testing.T) {
	s, pool := samlStore(t)
	if err := s.Put(ctx, "acme", samlConfig(samlIdP(t))); err != nil {
		t.Fatal(err)
	}
	fresh, err := s.UseAssertion(ctx, "acme", "okta", samlEntity, "_a1", time.Now().Add(time.Hour))
	if err != nil || !fresh {
		t.Fatalf("first use: %v %v", fresh, err)
	}
	if again, _ := s.UseAssertion(ctx, "acme", "okta", samlEntity, "_a1", time.Now().Add(time.Hour)); again {
		t.Error("a replay was accepted")
	}
	// Another id, or another entity with the same id, is another assertion.
	if ok, _ := s.UseAssertion(ctx, "acme", "okta", samlEntity, "_a2", time.Now().Add(-time.Minute)); !ok {
		t.Error("another id")
	}
	if ok, _ := s.UseAssertion(ctx, "acme", "okta", "https://other.example.com", "_a1", time.Now().Add(time.Hour)); !ok {
		t.Error("another issuer")
	}
	if err := s.PurgeAssertions(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM saml_assertions`).Scan(&n)
	if n != 2 {
		t.Errorf("%d records after the purge: only the one that expired goes", n)
	}
	// The records go with the provider.
	if err := s.Delete(ctx, "acme", "okta"); err != nil {
		t.Fatal(err)
	}
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM saml_assertions`).Scan(&n)
	if n != 0 {
		t.Errorf("%d records after the delete", n)
	}
}

func TestSAMLDefine(t *testing.T) {
	s, pool := samlStore(t)
	i := samlIdP(t)
	define := func(c idpstore.Config) (string, error) {
		var action string
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			var err error
			action, err = s.Define(ctx, dbgen.New(tx), "acme", c)
			return err
		})
		return action, err
	}
	c := samlConfig(i)
	if a, err := define(c); err != nil || a != "created" {
		t.Fatalf("created: %q %v", a, err)
	}
	if a, err := define(c); err != nil || a != "" {
		t.Errorf("unchanged: %q %v", a, err)
	}
	c.ButtonLabel = "Okta staff"
	if a, err := define(c); err != nil || a != "updated" {
		t.Errorf("updated: %q %v", a, err)
	}
	if got, _ := s.Get(ctx, "acme", "okta"); got.ButtonLabel != "Okta staff" || got.Type != "saml" {
		t.Errorf("Get: %+v", got)
	}
	bad := samlConfig(i)
	bad.Provider, bad.SAML.MetadataXML = "fresh", ""
	if _, err := define(bad); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("no metadata: %v", err)
	}
	// An address is read at Define, and the stored metadata is reused while it is fresh.
	srv := newSAMLServer(t, i.MetadataXML())
	u := samlConfig(i)
	u.Provider = "fetched"
	u.SAML = &idpstore.SAML{MetadataURL: srv.URL}
	if a, err := define(u); err != nil || a != "created" || srv.hits.Load() != 1 {
		t.Fatalf("address: %q %v %d", a, err, srv.hits.Load())
	}
	if a, err := define(u); err != nil || a != "" || srv.hits.Load() != 1 {
		t.Errorf("same address: %q %v %d", a, err, srv.hits.Load())
	}
}

// weakIdP makes a provider whose RSA key is too short to be trusted.
func weakIdP(t *testing.T, entityID string) *samltest.IdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024) // NOSONAR: the test of the refusal
	if err != nil {
		t.Fatal(err)
	}
	return samltest.FromKey(t, entityID, key)
}
