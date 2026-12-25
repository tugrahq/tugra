package ldapauth_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/ldapauth"
)

var ctx = context.Background()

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

func anyURL(string) error { return nil }

func TestStoreKeepsThePasswordEncryptedAndOnlyWhenItStillFits(t *testing.T) {
	pool := newPool(t)
	s := ldapauth.NewStore(pool, box(t, 0), anyURL)
	set := valid()
	if err := s.Put(ctx, "acme", ldapauth.Settings{}); !errors.Is(err, directory.ErrInvalid) {
		t.Fatalf("empty settings: %v", err)
	}
	set.Enabled = true
	if err := s.Put(ctx, "acme", set); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err := pool.QueryRow(ctx, "SELECT bind_password FROM ldap_settings WHERE tenant_id = 'acme'").Scan(&raw); err != nil || strings.Contains(string(raw), "secret") {
		t.Fatalf("stored %q, %v", raw, err)
	}
	eff, ok, err := s.Effective(ctx, "acme")
	if err != nil || !ok || eff.BindPassword != "secret" {
		t.Fatalf("effective: %+v %v %v", eff, ok, err)
	}
	// The same password under another tenant's name does not open.
	if _, err := box(t, 0).Open(raw, "ldap_bind_password/globex"); err == nil {
		t.Fatal("the password opens under the use of another tenant")
	}
	// Left out, it stays when the URL and the bind DN stay.
	set.BindPassword, set.TimeoutSeconds = "", 9
	if err := s.Put(ctx, "acme", set); err != nil {
		t.Fatal(err)
	}
	eff, _, _ = s.Effective(ctx, "acme")
	if eff.BindPassword != "secret" || eff.TimeoutSeconds != 9 {
		t.Fatalf("%+v", eff)
	}
	// Not when either changes, so that a new address does not get the old password.
	for _, edit := range []func(*ldapauth.Settings){
		func(s *ldapauth.Settings) { s.URL = "ldaps://other.example.com" },
		func(s *ldapauth.Settings) { s.BindDN = "cn=other,dc=example,dc=com" },
	} {
		c := set
		edit(&c)
		if err := s.Put(ctx, "acme", c); !errors.Is(err, directory.ErrInvalid) {
			t.Fatalf("a changed target kept the password: %v", err)
		}
	}
	// A server that the check refuses is not saved.
	refusing := ldapauth.NewStore(pool, box(t, 0), func(string) error { return directory.ErrInvalid })
	if err := refusing.Put(ctx, "globex", valid()); !errors.Is(err, directory.ErrInvalid) {
		t.Fatalf("%v", err)
	}
	if _, err := s.Get(ctx, "globex"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("a refused write was saved: %v", err)
	}
	// Disabled settings are not effective; the system realm has none; delete works once.
	set.Enabled = false
	if err := s.Put(ctx, "acme", set); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Effective(ctx, "acme"); ok {
		t.Fatal("disabled settings are effective")
	}
	if err := s.Put(ctx, directory.SystemTenant, valid()); !errors.Is(err, directory.ErrNotFound) && !errors.Is(err, directory.ErrInvalid) {
		t.Fatalf("system realm: %v", err)
	}
	if err := s.Delete(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "acme"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestSecretsAreRotated(t *testing.T) {
	pool := newPool(t)
	old := ldapauth.NewStore(pool, box(t, 0), anyURL)
	for _, tenant := range []string{"acme", "globex"} {
		if err := old.Put(ctx, tenant, valid()); err != nil {
			t.Fatal(err)
		}
	}
	rotated := ldapauth.NewStore(pool, box(t, 1, 0), anyURL)
	if n, err := rotated.Pending(ctx); err != nil || n != 2 {
		t.Fatalf("pending %d %v", n, err)
	}
	if n, err := rotated.Reencrypt(ctx); err != nil || n != 2 {
		t.Fatalf("moved %d %v", n, err)
	}
	if n, err := rotated.Reencrypt(ctx); err != nil || n != 0 {
		t.Fatalf("second run moved %d %v", n, err)
	}
	only := ldapauth.NewStore(pool, box(t, 1), anyURL)
	if n, err := only.Unreadable(ctx); err != nil || n != 0 {
		t.Fatalf("unreadable %d %v", n, err)
	}
	set := valid()
	set.Enabled = true
	if err := only.Put(ctx, "acme", set); err != nil {
		t.Fatal(err)
	}
	if eff, _, err := only.Effective(ctx, "acme"); err != nil || eff.BindPassword != "secret" {
		t.Fatalf("%v", err)
	}
	if only.Name() == "" {
		t.Fatal("no name")
	}
	// A lost key is reported, and its password is not in the error.
	lost := ldapauth.NewStore(pool, box(t, 5), anyURL)
	if n, err := lost.Unreadable(ctx); err != nil || n != 2 {
		t.Fatalf("unreadable %d %v", n, err)
	}
	if n, err := lost.Reencrypt(ctx); err == nil || n != 0 || strings.Contains(err.Error(), "secret") {
		t.Fatalf("moved %d %v", n, err)
	}
}
