package idpstore_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/idpstore"
)

var ctx = context.Background()

const googleSecret = "google-client-secret-that-must-not-leak"

func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := db.Open(ctx, dbtest.New(t), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"acme", "globex"} {
		if err := directory.CreateTenant(ctx, pool, id, id); err != nil {
			t.Fatal(err)
		}
	}
	return pool
}

func box(t *testing.T, fills ...byte) *encrypt.Box {
	t.Helper()
	keys := make([][]byte, len(fills))
	for i, f := range fills {
		keys[i] = []byte(strings.Repeat(string(rune('a'+f)), 32))
	}
	b, err := encrypt.New(keys[0], keys[1:]...)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func p8(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func google() idpstore.Config {
	return idpstore.Config{Provider: "google", ClientID: "id.apps.example", ClientSecret: []byte(googleSecret), Enabled: true}
}

func apple(t *testing.T) idpstore.Config {
	return idpstore.Config{Provider: "apple", ClientID: "com.example.web", TeamID: "TEAM123456", KeyID: "KEY1234567", PrivateKey: p8(t), Enabled: true}
}

func TestPutAndReadBack(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	if _, err := s.Get(ctx, "acme", "google"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("Get before Put: %v", err)
	}
	g := google()
	g.AllowSignUp = true
	a := apple(t)
	for _, c := range []idpstore.Config{g, a} {
		if err := s.Put(ctx, "acme", c); err != nil {
			t.Fatalf("Put %s: %v", c.Provider, err)
		}
	}
	got, err := s.Get(ctx, "acme", "google")
	if err != nil {
		t.Fatal(err)
	}
	want := idpstore.Stored{Type: "google", Scopes: []string{}, EmailTrust: "claim", Provider: "google", ClientID: "id.apps.example", Enabled: true, AllowSignUp: true, ClientSecretSet: true, AdditionalClientIDs: []string{}, DefaultRoles: []string{}, AllowedDomains: []string{}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Get google = %+v, want %+v", got, want)
	}
	got, err = s.Get(ctx, "acme", "apple")
	if err != nil {
		t.Fatal(err)
	}
	want = idpstore.Stored{Type: "apple", Scopes: []string{}, EmailTrust: "claim", Provider: "apple", ClientID: "com.example.web", Enabled: true, TeamID: "TEAM123456", KeyID: "KEY1234567", PrivateKeySet: true, AdditionalClientIDs: []string{}, DefaultRoles: []string{}, AllowedDomains: []string{}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Get apple = %+v, want %+v", got, want)
	}
	list, err := s.List(ctx, "acme")
	if err != nil || len(list) != 2 || list[0].Provider != "apple" || list[1].Provider != "google" {
		t.Errorf("List = %+v, %v", list, err)
	}
	if other, err := s.List(ctx, "globex"); err != nil || len(other) != 0 {
		t.Errorf("another tenant sees %+v, %v", other, err)
	}

	eff, err := s.Effective(ctx, "acme", "google")
	if err != nil || string(eff.ClientSecret) != googleSecret || eff.ClientID != "id.apps.example" || !eff.AllowSignUp || !eff.Enabled {
		t.Errorf("Effective google = %+v, %v", eff, err)
	}
	eff, err = s.Effective(ctx, "acme", "apple")
	if err != nil || string(eff.PrivateKey) != string(a.PrivateKey) || eff.TeamID != "TEAM123456" || eff.KeyID != "KEY1234567" {
		t.Errorf("Effective apple: %v", err)
	}
	if _, err := s.Effective(ctx, "globex", "google"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("Effective of another tenant: %v", err)
	}
}

func TestSecretsAreEncryptedAtRest(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	a := apple(t)
	for _, c := range []idpstore.Config{google(), a} {
		if err := s.Put(ctx, "acme", c); err != nil {
			t.Fatal(err)
		}
	}
	var row string
	if err := pool.QueryRow(ctx, "SELECT string_agg(row_to_json(p)::text || encode(client_secret, 'escape') || encode(apple_key, 'escape'), ' ') FROM identity_providers p").Scan(&row); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row, googleSecret) || strings.Contains(row, "BEGIN PRIVATE KEY") {
		t.Fatal("a secret is stored in clear")
	}
	// A value copied to another row does not decrypt there.
	if _, err := pool.Exec(ctx, "UPDATE identity_providers SET client_secret = (SELECT client_secret FROM identity_providers WHERE provider = 'google') WHERE provider = 'apple'"); err != nil {
		t.Fatal(err)
	}
	var sealed []byte
	if err := pool.QueryRow(ctx, "SELECT client_secret FROM identity_providers WHERE provider = 'google'").Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if _, err := box(t, 0).Open(sealed, "idp_secret/acme/apple"); err == nil {
		t.Error("a secret opens for another provider")
	}
	if _, err := box(t, 0).Open(sealed, "idp_secret/globex/google"); err == nil {
		t.Error("a secret opens for another tenant")
	}
}

func TestPutKeepsTheSecretOnlyWhenTheIdentityStays(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	if err := s.Put(ctx, "acme", google()); err != nil {
		t.Fatal(err)
	}
	// Left out: kept.
	again := google()
	again.ClientSecret = nil
	again.AllowSignUp = true
	if err := s.Put(ctx, "acme", again); err != nil {
		t.Fatalf("keep the secret: %v", err)
	}
	if eff, err := s.Effective(ctx, "acme", "google"); err != nil || string(eff.ClientSecret) != googleSecret || !eff.AllowSignUp {
		t.Fatalf("after keep: %+v, %v", eff, err)
	}
	// A new client id needs a new secret, so that a secret cannot be sent to another application.
	moved := again
	moved.ClientID = "other.apps.example"
	if err := s.Put(ctx, "acme", moved); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("changed client id without secret: %v", err)
	}
	moved.ClientSecret = []byte("another-secret")
	if err := s.Put(ctx, "acme", moved); err != nil {
		t.Fatal(err)
	}
	// Apple: the team id and the key id are part of the identity too.
	a := apple(t)
	if err := s.Put(ctx, "acme", a); err != nil {
		t.Fatal(err)
	}
	keep := a
	keep.PrivateKey = nil
	if err := s.Put(ctx, "acme", keep); err != nil {
		t.Fatalf("keep the key: %v", err)
	}
	for name, mutate := range map[string]func(*idpstore.Config){
		"client id": func(c *idpstore.Config) { c.ClientID = "com.example.other" },
		"team id":   func(c *idpstore.Config) { c.TeamID = "TEAMOTHER00" },
		"key id":    func(c *idpstore.Config) { c.KeyID = "KEYOTHER000" },
	} {
		c := keep
		mutate(&c)
		if err := s.Put(ctx, "acme", c); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("changed %s without a key: %v", name, err)
		}
	}
}

func TestPutValidates(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaDER, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalPKCS8PrivateKey(p384)
	sec1, _ := x509.MarshalECPrivateKey(mustP256(t))
	pemOf := func(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }

	cases := map[string]func(*idpstore.Config){
		"unknown provider":        func(c *idpstore.Config) { c.Provider = "github" },
		"no client id":            func(c *idpstore.Config) { c.ClientID = "" },
		"client id with control":  func(c *idpstore.Config) { c.ClientID = "a\nb" },
		"client id with space":    func(c *idpstore.Config) { c.ClientID = "a b" },
		"client id not ascii":     func(c *idpstore.Config) { c.ClientID = "id.\u00e9" },
		"client id too long":      func(c *idpstore.Config) { c.ClientID = strings.Repeat("a", 256) },
		"no secret":               func(c *idpstore.Config) { c.ClientSecret = nil },
		"secret too long":         func(c *idpstore.Config) { c.ClientSecret = []byte(strings.Repeat("s", 2000)) },
		"google with team id":     func(c *idpstore.Config) { c.TeamID = "TEAM123456" },
		"google with private key": func(c *idpstore.Config) { c.PrivateKey = []byte("x") },
		"google with key id":      func(c *idpstore.Config) { c.KeyID = "KEY1234567" },
	}
	for name, mutate := range cases {
		c := google()
		mutate(&c)
		err := s.Put(ctx, "acme", c)
		if !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), googleSecret) {
			t.Errorf("%s: the error repeats the secret", name)
		}
	}
	appleCases := map[string]func(*idpstore.Config){
		"no team id":           func(c *idpstore.Config) { c.TeamID = "" },
		"no key id":            func(c *idpstore.Config) { c.KeyID = "" },
		"no key":               func(c *idpstore.Config) { c.PrivateKey = nil },
		"apple with a secret":  func(c *idpstore.Config) { c.ClientSecret = []byte("x") },
		"not pem":              func(c *idpstore.Config) { c.PrivateKey = []byte("not a key") },
		"rsa key":              func(c *idpstore.Config) { c.PrivateKey = pemOf("PRIVATE KEY", rsaDER) },
		"p384 key":             func(c *idpstore.Config) { c.PrivateKey = pemOf("PRIVATE KEY", p384DER) },
		"sec1 key":             func(c *idpstore.Config) { c.PrivateKey = pemOf("EC PRIVATE KEY", sec1) },
		"key too large":        func(c *idpstore.Config) { c.PrivateKey = []byte(strings.Repeat("a", 5000)) },
		"team id with control": func(c *idpstore.Config) { c.TeamID = "T\x00" },
	}
	for name, mutate := range appleCases {
		c := apple(t)
		mutate(&c)
		if err := s.Put(ctx, "acme", c); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		} else if strings.Contains(err.Error(), "PRIVATE KEY") {
			t.Errorf("%s: the error repeats the key", name)
		}
	}
	if n := rowCount(t, pool); n != 0 {
		t.Errorf("%d rows after refused writes", n)
	}
	// The system realm has no authorization endpoint, so no providers.
	if err := s.Put(ctx, directory.SystemTenant, google()); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("system realm: %v", err)
	}
	if err := s.Put(ctx, "nobody", google()); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("unknown tenant: %v", err)
	}
}

func mustP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func rowCount(t *testing.T, pool *pgxpool.Pool) (n int) {
	t.Helper()
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM identity_providers").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestEnabledListsOnlyUsableProviders(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	if got, err := s.Enabled(ctx, "acme"); err != nil || len(got) != 0 {
		t.Fatalf("nothing configured: %v, %v", got, err)
	}
	g := google()
	g.Enabled = false
	if err := s.Put(ctx, "acme", g); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "acme", apple(t)); err != nil {
		t.Fatal(err)
	}
	got, err := s.Enabled(ctx, "acme")
	if err != nil || !slices.Equal(got, []string{"apple"}) {
		t.Errorf("Enabled = %v, %v", got, err)
	}
	// A row that lost its secret (written by hand) is not offered.
	if _, err := pool.Exec(ctx, "UPDATE identity_providers SET apple_key = ''::bytea WHERE provider = 'apple'"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Enabled(ctx, "acme"); err != nil || len(got) != 0 {
		t.Errorf("incomplete row is offered: %v, %v", got, err)
	}
	if got, err := s.Enabled(ctx, "globex"); err != nil || len(got) != 0 {
		t.Errorf("another tenant: %v, %v", got, err)
	}
	if got, err := s.Enabled(ctx, directory.SystemTenant); err != nil || len(got) != 0 {
		t.Errorf("system realm: %v, %v", got, err)
	}
}

func TestDelete(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	if err := s.Delete(ctx, "acme", "google"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("Delete of nothing: %v", err)
	}
	if err := s.Put(ctx, "acme", google()); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "globex", "google"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("Delete in another tenant: %v", err)
	}
	if err := s.Delete(ctx, "acme", "google"); err != nil {
		t.Fatal(err)
	}
	if n := rowCount(t, pool); n != 0 {
		t.Errorf("%d rows left", n)
	}
	if err := s.Delete(ctx, "acme", "github"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("unknown provider: %v", err)
	}
}

func TestEffectiveOfAnUnknownProvider(t *testing.T) {
	s := idpstore.NewStore(newPool(t), box(t, 0))
	if _, err := s.Effective(ctx, "acme", "github"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("Effective: %v", err)
	}
	if _, err := s.Get(ctx, "acme", "github"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("Get: %v", err)
	}
}

// The configuration file owns what it defines: the API cannot change it, and
// what the file stops defining is released and stays.
func TestDefineLocksAndReleases(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	define := func(c idpstore.Config) (string, error) {
		var action string
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) (err error) {
			action, err = s.Define(ctx, dbgen.New(tx), "acme", c)
			return err
		})
		return action, err
	}
	if action, err := define(google()); err != nil || action != "created" {
		t.Fatalf("first Define = %q, %v", action, err)
	}
	if action, err := define(google()); err != nil || action != "" {
		t.Errorf("Define of the same = %q, %v", action, err)
	}
	changed := google()
	changed.AllowSignUp = true
	if action, err := define(changed); err != nil || action != "updated" {
		t.Errorf("Define of a change = %q, %v", action, err)
	}
	audiences := changed
	audiences.AdditionalClientIDs = []string{"ios.apps.example"}
	if action, err := define(audiences); err != nil || action != "updated" {
		t.Errorf("Define of other audiences = %q, %v", action, err)
	}
	if action, err := define(audiences); err != nil || action != "" {
		t.Errorf("Define of the same audiences = %q, %v", action, err)
	}
	got, err := s.Get(ctx, "acme", "google")
	if err != nil || !got.Locked || !got.AllowSignUp || !slices.Equal(got.AdditionalClientIDs, []string{"ios.apps.example"}) {
		t.Fatalf("after Define: %+v, %v", got, err)
	}
	if err := s.Put(ctx, "acme", google()); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("Put over the file: %v", err)
	}
	if err := s.Delete(ctx, "acme", "google"); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("Delete of the file's: %v", err)
	}
	// A secret that changed in the file is written.
	newSecret := changed
	newSecret.ClientSecret = []byte("rotated-in-the-file")
	if action, err := define(newSecret); err != nil || action != "updated" {
		t.Errorf("Define of a new secret = %q, %v", action, err)
	}
	if eff, _ := s.Effective(ctx, "acme", "google"); string(eff.ClientSecret) != "rotated-in-the-file" {
		t.Error("the secret of the file is not stored")
	}
	// The file needs a secret, there is nothing to keep.
	noSecret := changed
	noSecret.ClientSecret = nil
	if _, err := define(noSecret); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("Define without a secret: %v", err)
	}

	locked, err := idpstore.Locked(ctx, dbgen.New(pool))
	if err != nil || !slices.Equal(locked, []idpstore.Ref{{Tenant: "acme", Provider: "google"}}) {
		t.Fatalf("Locked = %v, %v", locked, err)
	}
	if err := idpstore.Release(ctx, dbgen.New(pool), locked[0]); err != nil {
		t.Fatal(err)
	}
	if left, _ := idpstore.Locked(ctx, dbgen.New(pool)); len(left) != 0 {
		t.Errorf("still locked: %v", left)
	}
	if err := s.Put(ctx, "acme", changed); err != nil {
		t.Errorf("Put after release: %v", err)
	}

	// A provider that exists and is not the file's is claimed.
	if err := s.Put(ctx, "acme", apple(t)); err != nil {
		t.Fatal(err)
	}
	a := apple(t)
	if action, err := define(a); err != nil || action != "claimed" {
		t.Errorf("Define over an API row = %q, %v", action, err)
	}
	if action, err := define(a); err != nil || action != "updated" && action != "" {
		t.Errorf("Define again = %q, %v", action, err)
	}
}

func TestDefineRefusesWhatPutRefuses(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	bad := google()
	bad.ClientID = ""
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, err := s.Define(ctx, dbgen.New(tx), "acme", bad)
		return err
	})
	if !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("Define of invalid: %v", err)
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		_, err := s.Define(ctx, dbgen.New(tx), directory.SystemTenant, google())
		return err
	})
	if !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("Define in the system realm: %v", err)
	}
}

func TestSecretsAreRotated(t *testing.T) {
	pool := newPool(t)
	old := idpstore.NewStore(pool, box(t, 0))
	a := apple(t)
	for _, c := range []idpstore.Config{google(), a} {
		if err := old.Put(ctx, "acme", c); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Put(ctx, "globex", google()); err != nil {
		t.Fatal(err)
	}
	if n, err := old.Pending(ctx); err != nil || n != 0 {
		t.Fatalf("pending under the current key = %d, %v", n, err)
	}
	if n, err := old.Unreadable(ctx); err != nil || n != 0 {
		t.Fatalf("unreadable = %d, %v", n, err)
	}
	rotated := idpstore.NewStore(pool, box(t, 1, 0))
	if n, err := rotated.Pending(ctx); err != nil || n != 3 {
		t.Fatalf("pending = %d, %v", n, err)
	}
	if n, err := rotated.Unreadable(ctx); err != nil || n != 0 {
		t.Fatalf("unreadable with the old key configured = %d, %v", n, err)
	}
	if n, err := rotated.Reencrypt(ctx); err != nil || n != 3 {
		t.Fatalf("moved %d, %v", n, err)
	}
	if n, err := rotated.Pending(ctx); err != nil || n != 0 {
		t.Fatalf("pending = %d, %v", n, err)
	}
	// Nothing left to do, and a second run changes nothing.
	if n, err := rotated.Reencrypt(ctx); err != nil || n != 0 {
		t.Fatalf("second run moved %d, %v", n, err)
	}
	// The old key can go.
	only := idpstore.NewStore(pool, box(t, 1))
	g, err := only.Effective(ctx, "acme", "google")
	if err != nil || string(g.ClientSecret) != googleSecret {
		t.Fatalf("cannot read the secret with the new key alone: %v", err)
	}
	ap, err := only.Effective(ctx, "acme", "apple")
	if err != nil || string(ap.PrivateKey) != string(a.PrivateKey) {
		t.Fatalf("cannot read the key with the new key alone: %v", err)
	}
	if n, err := only.Unreadable(ctx); err != nil || n != 0 {
		t.Errorf("unreadable = %d, %v", n, err)
	}
}

func TestLostKeyIsReportedAndNothingIsMoved(t *testing.T) {
	pool := newPool(t)
	if err := idpstore.NewStore(pool, box(t, 0)).Put(ctx, "acme", google()); err != nil {
		t.Fatal(err)
	}
	if err := idpstore.NewStore(pool, box(t, 0)).Put(ctx, "globex", google()); err != nil {
		t.Fatal(err)
	}
	lost := idpstore.NewStore(pool, box(t, 2))
	if n, err := lost.Unreadable(ctx); err != nil || n != 2 {
		t.Errorf("unreadable = %d, %v", n, err)
	}
	n, err := lost.Reencrypt(ctx)
	if err == nil || n != 0 || strings.Contains(err.Error(), googleSecret) {
		t.Errorf("moved %d, %v", n, err)
	}
	if !strings.Contains(err.Error(), "acme") || !strings.Contains(err.Error(), "google") {
		t.Errorf("the error does not name the provider: %v", err)
	}
	if _, err := lost.Effective(ctx, "acme", "google"); err == nil || strings.Contains(err.Error(), googleSecret) {
		t.Errorf("Effective with a lost key: %v", err)
	}
	// Saving the secret again repairs it.
	if err := lost.Put(ctx, "acme", google()); err != nil {
		t.Fatal(err)
	}
	if eff, err := lost.Effective(ctx, "acme", "google"); err != nil || string(eff.ClientSecret) != googleSecret {
		t.Errorf("after saving again: %v", err)
	}
	if lost.Name() == "" {
		t.Error("no name")
	}
}

func TestReencryptDoesNotOverwriteAConcurrentChange(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	if err := s.Put(ctx, "acme", google()); err != nil {
		t.Fatal(err)
	}
	// The value that a replica read before another one saved a new secret.
	var stale []byte
	if err := pool.QueryRow(ctx, "SELECT client_secret FROM identity_providers").Scan(&stale); err != nil {
		t.Fatal(err)
	}
	newer := google()
	newer.ClientSecret = []byte("newer-secret")
	if err := s.Put(ctx, "acme", newer); err != nil {
		t.Fatal(err)
	}
	n, err := dbgen.New(pool).ReencryptIdentityProviderSecrets(ctx, dbgen.ReencryptIdentityProviderSecretsParams{
		TenantID: "acme", Provider: "google", ClientSecret: []byte("x"), AppleKey: []byte{},
		PreviousClientSecret: stale, PreviousAppleKey: []byte{},
	})
	if err != nil || n != 0 {
		t.Fatalf("a stale value was written over: %d, %v", n, err)
	}
	if eff, err := s.Effective(ctx, "acme", "google"); err != nil || string(eff.ClientSecret) != "newer-secret" {
		t.Errorf("the newer secret was overwritten: %v", err)
	}
}

func TestValidateChecksWithoutTheDatabase(t *testing.T) {
	if err := idpstore.Validate(google()); err != nil {
		t.Errorf("a valid Google block: %v", err)
	}
	if err := idpstore.Validate(apple(t)); err != nil {
		t.Errorf("a valid Apple block: %v", err)
	}
	bad := google()
	bad.TeamID = "TEAM123456"
	if err := idpstore.Validate(bad); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("a Google block with a team id: %v", err)
	}
	// A secret that is left out is not an error: a write may keep the stored one.
	noSecret := google()
	noSecret.ClientSecret = nil
	if err := idpstore.Validate(noSecret); err != nil {
		t.Errorf("no secret: %v", err)
	}
}

func TestAdditionalClientIDs(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	g := google()
	g.AdditionalClientIDs = []string{"android.apps.example", "ios.apps.example"}
	if err := s.Put(ctx, "acme", g); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, "acme", "google")
	if err != nil || !slices.Equal(got.AdditionalClientIDs, g.AdditionalClientIDs) {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	eff, err := s.Effective(ctx, "acme", "google")
	if err != nil || !slices.Equal(eff.AdditionalClientIDs, g.AdditionalClientIDs) {
		t.Fatalf("Effective = %+v, %v", eff, err)
	}
	// A write that leaves the list out empties it, like every other field.
	g.AdditionalClientIDs = nil
	if err := s.Put(ctx, "acme", g); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(ctx, "acme", "google"); len(got.AdditionalClientIDs) != 0 || got.AdditionalClientIDs == nil {
		t.Errorf("list after a write without it = %#v", got.AdditionalClientIDs)
	}
	for name, ids := range map[string][]string{
		"twice":         {"a.example", "a.example"},
		"the client id": {g.ClientID},
		"a space":       {"a b"},
		"empty":         {""},
		"too many":      {"1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11"},
	} {
		bad := g
		bad.AdditionalClientIDs = ids
		if err := s.Put(ctx, "acme", bad); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: Put = %v, want ErrInvalid", name, err)
		}
	}
}

func TestPolicyIsStoredAndChecked(t *testing.T) {
	pool := newPool(t)
	s := idpstore.NewStore(pool, box(t, 0))
	if err := directory.CreateRole(ctx, pool, "acme", directory.Role{ID: "member", Name: "Member"}); err != nil {
		t.Fatal(err)
	}
	g := google()
	g.DefaultRoles = []string{"member"}
	g.AllowedDomains = []string{"acme.example", "mail.acme.example"}
	if err := s.Put(ctx, "acme", g); err != nil {
		t.Fatal(err)
	}
	eff, err := s.Effective(ctx, "acme", "google")
	if err != nil || !slices.Equal(eff.DefaultRoles, g.DefaultRoles) || !slices.Equal(eff.AllowedDomains, g.AllowedDomains) {
		t.Fatalf("Effective = %+v, %v", eff, err)
	}
	for name, mutate := range map[string]func(*idpstore.Config){
		"unknown role": func(c *idpstore.Config) { c.DefaultRoles = []string{"nobody"} },
		"bad role id":  func(c *idpstore.Config) { c.DefaultRoles = []string{"Not A Role"} },
		"role twice":   func(c *idpstore.Config) { c.DefaultRoles = []string{"member", "member"} },
		"too many roles": func(c *idpstore.Config) {
			c.DefaultRoles = slices.Repeat([]string{"member"}, idpstore.MaxDefaultRoles+1)
		},
		"upper case domain": func(c *idpstore.Config) { c.AllowedDomains = []string{"Acme.example"} },
		"one label":         func(c *idpstore.Config) { c.AllowedDomains = []string{"localhost"} },
		"wildcard":          func(c *idpstore.Config) { c.AllowedDomains = []string{"*.acme.example"} },
		"address":           func(c *idpstore.Config) { c.AllowedDomains = []string{"a@acme.example"} },
		"domain twice":      func(c *idpstore.Config) { c.AllowedDomains = []string{"acme.example", "acme.example"} },
		"too many domains": func(c *idpstore.Config) {
			c.AllowedDomains = slices.Repeat([]string{"acme.example"}, idpstore.MaxAllowedDomains+1)
		},
	} {
		c := google()
		mutate(&c)
		if err := s.Put(ctx, "acme", c); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: Put = %v, want ErrInvalid", name, err)
		}
	}
	// A change of the policy is a change for the configuration file too.
	if _, err := s.Define(ctx, dbgen.New(pool), "acme", g); err != nil {
		t.Fatal(err)
	}
	g.AllowedDomains = []string{"acme.example"}
	if action, err := s.Define(ctx, dbgen.New(pool), "acme", g); err != nil || action != "updated" {
		t.Errorf("Define with another list = %q, %v", action, err)
	}
}

func TestDomainAllowed(t *testing.T) {
	list := []string{"acme.example"}
	cases := []struct {
		name     string
		provider string
		domains  []string
		email    string
		verified bool
		hd       string
		want     bool
	}{
		{"no list", idpstore.Google, nil, "a@anywhere.example", false, "", true},
		{"google workspace", idpstore.Google, list, "a@acme.example", true, "acme.example", true},
		{"google without hd", idpstore.Google, list, "a@acme.example", true, "", false},
		{"google hd of another domain", idpstore.Google, list, "a@acme.example", true, "other.example", false},
		{"google hd in list but address not", idpstore.Google, list, "a@other.example", true, "acme.example", false},
		{"not verified", idpstore.Google, list, "a@acme.example", false, "acme.example", false},
		{"subdomain", idpstore.Apple, list, "a@mail.acme.example", true, "", false},
		{"parent of a listed subdomain", idpstore.Apple, []string{"mail.acme.example"}, "a@acme.example", true, "", false},
		{"suffix trick", idpstore.Apple, list, "a@evilacme.example", true, "", false},
		{"apple exact", idpstore.Apple, list, "a@acme.example", true, "", true},
		{"apple relay", idpstore.Apple, list, "x@privaterelay.appleid.com", true, "", false},
		{"no address", idpstore.Apple, list, "", true, "", false},
		{"no domain", idpstore.Apple, list, "a@", true, "", false},
		{"upper case address", idpstore.Apple, list, "a@ACME.example", true, "", true},
	}
	for _, c := range cases {
		cfg := idpstore.Config{Provider: c.provider, AllowedDomains: c.domains}
		if got := cfg.DomainAllowed(c.email, c.verified, c.hd); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
