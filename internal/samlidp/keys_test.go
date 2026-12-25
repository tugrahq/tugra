package samlidp_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/samlidp"
)

var ctx = context.Background()

func setup(t *testing.T) (*pgxpool.Pool, *samlidp.Keys, *encrypt.Box) {
	t.Helper()
	pool, err := db.Open(ctx, dbtest.New(t), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateTenant(ctx, pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	box, err := encrypt.New(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return pool, samlidp.NewKeys(pool, box), box
}

func TestEnsureMakesOneKeyEvenWhenRacing(t *testing.T) {
	pool, keys, _ := setup(t)
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := keys.Ensure(ctx, "acme"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM saml_signing_keys WHERE tenant_id = 'acme'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d keys, %v", n, err)
	}
	signer, cert, err := keys.Signer(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := signer.Public().(*rsa.PublicKey)
	if !ok || pub.N.BitLen() != 2048 || cert.Subject.CommonName != "Tugra SAML acme" || cert.NotAfter.Sub(cert.NotBefore) < 4*365*24*time.Hour {
		t.Errorf("%v %v", pub, cert.Subject)
	}
	// The private key is not stored in the clear.
	var raw []byte
	if err := pool.QueryRow(ctx, `SELECT private_key FROM saml_signing_keys WHERE tenant_id = 'acme'`).Scan(&raw); err != nil || bytes.Contains(raw, pub.N.Bytes()[:16]) {
		t.Error("the private key looks unencrypted")
	}
	if err := keys.Ensure(ctx, directory.SystemTenant); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("system realm: %v", err)
	}
}

func TestRotationWaitsForPublication(t *testing.T) {
	pool, keys, _ := setup(t)
	if _, err := keys.Prepare(ctx, "acme", 0); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("prepare before any key: %v", err)
	}
	if err := keys.Ensure(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	_, first, _ := keys.Signer(ctx, "acme")
	if err := keys.Activate(ctx, "acme"); !errors.Is(err, samlidp.ErrNothingPrepared) {
		t.Errorf("%v", err)
	}
	next, err := keys.Prepare(ctx, "acme", 14)
	if err != nil || next.State != samlidp.StatePrepared || next.ActivatableAt.Before(time.Now().Add(13*24*time.Hour)) {
		t.Fatalf("%+v %v", next, err)
	}
	if _, err := keys.Prepare(ctx, "acme", 14); !errors.Is(err, samlidp.ErrPrepared) {
		t.Errorf("a second prepared key: %v", err)
	}
	if _, err := keys.Prepare(ctx, "acme", 91); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("publish_days 91: %v", err)
	}
	// Published at once, but it does not sign.
	pub, _ := keys.Published(ctx, "acme")
	if len(pub) != 2 || pub[0].State != samlidp.StateActive || pub[1].State != samlidp.StatePrepared {
		t.Fatalf("%+v", pub)
	}
	if _, cert, _ := keys.Signer(ctx, "acme"); !cert.Equal(first) {
		t.Error("the prepared key signs")
	}
	if err := keys.Activate(ctx, "acme"); !errors.Is(err, samlidp.ErrTooEarly) {
		t.Fatalf("activation on the first day: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE saml_signing_keys SET created_at = now() - interval '13 days' WHERE state = 'prepared'`); err != nil {
		t.Fatal(err)
	}
	if err := keys.Activate(ctx, "acme"); !errors.Is(err, samlidp.ErrTooEarly) {
		t.Fatalf("activation on day 13: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE saml_signing_keys SET created_at = now() - interval '14 days' WHERE state = 'prepared'`); err != nil {
		t.Fatal(err)
	}
	if err := keys.Activate(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	_, second, _ := keys.Signer(ctx, "acme")
	if second.Equal(first) {
		t.Fatal("the key did not change")
	}
	pub, _ = keys.Published(ctx, "acme")
	if len(pub) != 2 || pub[0].State != samlidp.StateActive || pub[1].State != samlidp.StateRetired {
		t.Fatalf("%+v", pub)
	}
	// One active key per tenant, by the database.
	if _, err := pool.Exec(ctx, `UPDATE saml_signing_keys SET state = 'active' WHERE state = 'retired'`); err == nil {
		t.Error("two active keys")
	}
	// The retired key leaves the metadata after the overlap and is then deleted.
	if _, err := pool.Exec(ctx, `UPDATE saml_signing_keys SET retired_at = now() - interval '31 days' WHERE state = 'retired'`); err != nil {
		t.Fatal(err)
	}
	if pub, _ = keys.Published(ctx, "acme"); len(pub) != 1 {
		t.Errorf("%+v", pub)
	}
	if err := keys.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM saml_signing_keys`).Scan(&n)
	if n != 1 {
		t.Errorf("%d keys after the purge", n)
	}
}

func TestExpiredCertificateFailsClosedAndIsPrepared90DaysBefore(t *testing.T) {
	pool, keys, _ := setup(t)
	if err := keys.Ensure(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	if err := keys.PrepareExpiring(ctx); err != nil {
		t.Fatal(err)
	}
	if l, _ := keys.List(ctx, "acme"); len(l) != 1 {
		t.Fatalf("prepared too early: %+v", l)
	}
	if _, err := pool.Exec(ctx, `UPDATE saml_signing_keys SET not_after = now() + interval '89 days'`); err != nil {
		t.Fatal(err)
	}
	if err := keys.PrepareExpiring(ctx); err != nil {
		t.Fatal(err)
	}
	if err := keys.PrepareExpiring(ctx); err != nil { // once
		t.Fatal(err)
	}
	if l, _ := keys.List(ctx, "acme"); len(l) != 2 {
		t.Fatalf("%+v", l)
	}
	s, ok, err := keys.SecondsToExpiry(ctx)
	if err != nil || !ok || s < 88*86400 || s > 90*86400 {
		t.Errorf("%v %v %v", s, ok, err)
	}
	// The certificate itself ends: the stored date is not the one checked.
	expired := samlidp.NewKeys(pool, mustBox(t)).WithClock(func() time.Time { return time.Now().Add(6 * 365 * 24 * time.Hour) })
	if _, _, err := expired.Signer(ctx, "acme"); !errors.Is(err, samlidp.ErrCertExpired) {
		t.Errorf("an expired certificate signed: %v", err)
	}
}

func mustBox(t *testing.T) *encrypt.Box {
	t.Helper()
	b, err := encrypt.New(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeyRotationOfTheEncryptionKey(t *testing.T) {
	pool, keys, _ := setup(t)
	if err := keys.Ensure(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	_, before, _ := keys.Signer(ctx, "acme")
	newKey := bytes.Repeat([]byte{2}, 32)
	box2, err := encrypt.New(newKey, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	k2 := samlidp.NewKeys(pool, box2)
	if n, _ := k2.Pending(ctx); n != 1 {
		t.Fatalf("pending %d", n)
	}
	if moved, err := k2.Reencrypt(ctx); err != nil || moved != 1 {
		t.Fatalf("%d %v", moved, err)
	}
	if n, _ := k2.Pending(ctx); n != 0 {
		t.Errorf("pending %d", n)
	}
	only, _ := encrypt.New(newKey)
	if _, after, err := samlidp.NewKeys(pool, only).Signer(ctx, "acme"); err != nil || !after.Equal(before) {
		t.Errorf("%v", err)
	}
	wrong, _ := encrypt.New(bytes.Repeat([]byte{9}, 32))
	if n, err := samlidp.NewKeys(pool, wrong).Unreadable(ctx); err != nil || n != 1 {
		t.Errorf("unreadable %d %v", n, err)
	}
}

func TestDropPreparedAndNames(t *testing.T) {
	_, keys, _ := setup(t)
	if keys.Name() == "" {
		t.Error("no name")
	}
	if err := keys.DropPrepared(ctx, "acme"); !errors.Is(err, samlidp.ErrNothingPrepared) {
		t.Errorf("%v", err)
	}
	if err := keys.Ensure(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Prepare(ctx, "acme", 5); err != nil {
		t.Fatal(err)
	}
	if err := keys.DropPrepared(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	if l, _ := keys.List(ctx, "acme"); len(l) != 1 || l[0].State != samlidp.StateActive {
		t.Errorf("%+v", l)
	}
}

// A database that is gone makes every operation fail, none of them answers.
func TestKeysAndServiceWithAClosedDatabase(t *testing.T) {
	pool, keys, _ := setup(t)
	if err := keys.Ensure(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	svc := &samlidp.Service{Pool: pool, Keys: keys}
	if _, err := svc.Create(ctx, "acme", samlidp.Registration{SAMLClient: directory.SAMLClient{
		ID: "wiki", EntityID: "https://wiki.example/sp", ACSURLs: []string{"https://wiki.example/acs"}}}); err != nil {
		t.Fatal(err)
	}
	pool.Close()
	if err := keys.Ensure(ctx, "acme"); err == nil {
		t.Error("ensure")
	}
	if _, err := keys.List(ctx, "acme"); err == nil {
		t.Error("list")
	}
	if _, err := keys.Published(ctx, "acme"); err == nil {
		t.Error("published")
	}
	if _, err := keys.Prepare(ctx, "acme", 5); err == nil {
		t.Error("prepare")
	}
	if err := keys.DropPrepared(ctx, "acme"); err == nil {
		t.Error("drop")
	}
	if err := keys.Activate(ctx, "acme"); err == nil {
		t.Error("activate")
	}
	if _, _, err := keys.Signer(ctx, "acme"); err == nil {
		t.Error("signer")
	}
	if err := keys.PrepareExpiring(ctx); err == nil {
		t.Error("prepare expiring")
	}
	if err := keys.Purge(ctx); err == nil {
		t.Error("purge")
	}
	if _, _, err := keys.SecondsToExpiry(ctx); err == nil {
		t.Error("seconds")
	}
	if _, err := keys.Reencrypt(ctx); err == nil {
		t.Error("reencrypt")
	}
	if _, err := keys.Pending(ctx); err == nil {
		t.Error("pending")
	}
	if _, err := keys.Unreadable(ctx); err == nil {
		t.Error("unreadable")
	}
	reg := samlidp.Registration{SAMLClient: directory.SAMLClient{ID: "b", EntityID: "https://b.example/sp", ACSURLs: []string{"https://b.example/acs"}}}
	if _, err := svc.Create(ctx, "acme", reg); err == nil {
		t.Error("create")
	}
	reg.ID = "wiki"
	if _, _, err := svc.Update(ctx, "acme", reg); err == nil {
		t.Error("update")
	}
	if _, err := svc.Metadata(ctx, "acme", "https://t.example/t/acme", "wiki"); err == nil {
		t.Error("metadata")
	}
}

func TestKeysRefuseBadInput(t *testing.T) {
	_, keys, _ := setup(t)
	if _, err := keys.Prepare(ctx, "acme", 0); err == nil {
		t.Error("zero days")
	}
	if _, err := keys.Prepare(ctx, "acme", 91); err == nil {
		t.Error("91 days")
	}
	if err := keys.Activate(ctx, "acme"); err == nil {
		t.Error("nothing to activate")
	}
	if _, err := keys.Prepare(ctx, "system", 5); err == nil {
		t.Error("the system realm has no keys")
	}
}
