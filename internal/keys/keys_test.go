package keys_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/keys"
)

func setup(t *testing.T) (*keys.Store, *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	pool, err := db.Open(ctx, dbtest.New(t), slog.New(slog.DiscardHandler))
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
	return store(t, pool, 1), pool
}

// store returns a Store as a replica with these keys would have it: the first
// one encrypts, the others only decrypt.
func store(t *testing.T, pool *pgxpool.Pool, fill byte, others ...byte) *keys.Store {
	t.Helper()
	var old [][]byte
	for _, o := range others {
		old = append(old, bytes.Repeat([]byte{o}, 32))
	}
	box, err := encrypt.New(bytes.Repeat([]byte{fill}, 32), old...)
	if err != nil {
		t.Fatal(err)
	}
	return keys.NewStore(pool, box)
}

func sign(t *testing.T, s *keys.Store, tenant string) string {
	t.Helper()
	key, err := s.Signing(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key.Private, KeyID: key.ID}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign([]byte(tenant))
	if err != nil {
		t.Fatal(err)
	}
	token, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// verifies reports whether the published keys of tenant accept token.
func verifies(t *testing.T, s *keys.Store, tenant, token string) bool {
	t.Helper()
	set, err := s.Public(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	found := set.Key(signed.Signatures[0].Protected.KeyID)
	if len(found) != 1 {
		return false
	}
	_, err = signed.Verify(found[0])
	return err == nil
}

func published(t *testing.T, s *keys.Store, tenant string) []jose.JSONWebKey {
	t.Helper()
	set, err := s.Public(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return set.Keys
}

func TestEachRealmHasItsOwnKey(t *testing.T) {
	s, _ := setup(t)
	seen := map[string]bool{}
	for _, tenant := range []string{"acme", "globex", directory.SystemTenant} {
		set := published(t, s, tenant)
		if len(set) != 1 || !set[0].IsPublic() || set[0].Algorithm != "RS256" || set[0].Use != "sig" || set[0].KeyID == "" {
			t.Fatalf("%s: keys = %+v", tenant, set)
		}
		seen[set[0].KeyID] = true
	}
	if len(seen) != 3 {
		t.Fatalf("%d distinct keys, want 3", len(seen))
	}
	token := sign(t, s, "acme")
	if !verifies(t, s, "acme", token) || verifies(t, s, "globex", token) {
		t.Fatal("a token of acme must verify for acme only")
	}
}

func TestUnknownTenant(t *testing.T) {
	s, _ := setup(t)
	ctx := context.Background()
	if _, err := s.Public(ctx, "nobody"); !errors.Is(err, keys.ErrNotFound) {
		t.Errorf("Public = %v", err)
	}
	if _, err := s.Signing(ctx, "nobody"); !errors.Is(err, keys.ErrNotFound) {
		t.Errorf("Signing = %v", err)
	}
	if err := s.Rotate(ctx, "nobody"); !errors.Is(err, keys.ErrNotFound) {
		t.Errorf("Rotate = %v", err)
	}
}

func TestPrivateKeyIsStoredEncrypted(t *testing.T) {
	s, pool := setup(t)
	ctx := context.Background()
	key, err := s.Signing(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	var stored []byte
	if err := pool.QueryRow(ctx, "SELECT private_key FROM signing_keys WHERE tenant_id = 'acme'").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stored, key.Private.D.Bytes()) {
		t.Fatal("the private exponent is readable in the database")
	}
	if _, err := store(t, pool, 2).Signing(ctx, "acme"); err == nil {
		t.Fatal("another encryption key read the private key")
	}
	if len(published(t, store(t, pool, 2), "acme")) != 1 {
		t.Fatal("publishing public keys must not need the encryption key")
	}
}

func TestRotationKeepsOldTokensVerifiable(t *testing.T) {
	s, pool := setup(t)
	ctx := context.Background()
	old := sign(t, s, "acme")
	if err := s.Rotate(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	current := sign(t, s, "acme")
	if !verifies(t, s, "acme", old) || !verifies(t, s, "acme", current) {
		t.Fatal("both tokens must verify after a rotation")
	}
	set := published(t, s, "acme")
	if len(set) != 2 || !verifies(t, s, "acme", current) {
		t.Fatalf("%d keys published, want 2", len(set))
	}

	if _, err := pool.Exec(ctx, "UPDATE signing_keys SET retired_at = now() - interval '25 hours' WHERE retired_at IS NOT NULL"); err != nil {
		t.Fatal(err)
	}
	if verifies(t, s, "acme", old) || !verifies(t, s, "acme", current) {
		t.Fatal("a key retired more than a day ago must not be published")
	}
	if err := s.Rotate(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM signing_keys WHERE tenant_id = 'acme'").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 2 {
		t.Fatalf("%d keys stored, want the expired one deleted", rows)
	}
}

func TestDeleteExpiredRemovesKeysPastRetention(t *testing.T) {
	s, pool := setup(t)
	ctx := context.Background()
	old := sign(t, s, "acme")
	sign(t, s, "globex")
	for _, tenant := range []string{"acme", "globex"} {
		if err := s.Rotate(ctx, tenant); err != nil {
			t.Fatal(err)
		}
	}
	// Only the key of acme has been retired for more than a day.
	if _, err := pool.Exec(ctx, "UPDATE signing_keys SET retired_at = now() - interval '25 hours' WHERE tenant_id = 'acme' AND retired_at IS NOT NULL"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteExpired(ctx); err != nil {
		t.Fatal(err)
	}
	count := func(tenant string) (n int) {
		t.Helper()
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM signing_keys WHERE tenant_id = $1", tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count("acme"); n != 1 {
		t.Errorf("acme keeps %d keys, want only the active one", n)
	}
	if n := count("globex"); n != 2 {
		t.Errorf("globex keeps %d keys, want the retired one during retention", n)
	}
	if verifies(t, s, "acme", old) {
		t.Error("a deleted key must not verify")
	}
}

func TestConcurrentUseKeepsOneSigningKey(t *testing.T) {
	s, pool := setup(t)
	ctx := context.Background()
	together := func(n int, f func() error) {
		var wg sync.WaitGroup
		for range n {
			wg.Go(func() {
				if err := f(); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
	}
	ids := sync.Map{}
	together(4, func() error {
		key, err := s.Signing(ctx, "acme")
		if err == nil {
			ids.Store(key.ID, true)
		}
		return err
	})
	count := 0
	ids.Range(func(any, any) bool { count++; return true })
	if count != 1 {
		t.Fatalf("%d first keys, want 1", count)
	}
	together(4, func() error { return s.Rotate(ctx, "acme") })
	var active int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM signing_keys WHERE tenant_id = 'acme' AND retired_at IS NULL").Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 1 {
		t.Fatalf("%d active keys, want 1", active)
	}
}

func TestDamagedKeysAreReported(t *testing.T) {
	s, pool := setup(t)
	ctx := context.Background()
	sign(t, s, "acme")
	if _, err := pool.Exec(ctx, "UPDATE signing_keys SET public_key = '\\x00'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Public(ctx, "acme"); err == nil {
		t.Error("a damaged public key was published")
	}
	// A private key copied from another row must not be used.
	sign(t, s, "globex")
	if _, err := pool.Exec(ctx, `UPDATE signing_keys SET private_key =
		(SELECT private_key FROM signing_keys WHERE tenant_id = 'globex') WHERE tenant_id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Signing(ctx, "acme"); err == nil {
		t.Error("the private key of another tenant was accepted")
	}
}

func TestDatabaseFailureIsNotAnUnknownTenant(t *testing.T) {
	s, pool := setup(t)
	ctx := context.Background()
	pool.Close()
	_, signing := s.Signing(ctx, "acme")
	_, public := s.Public(ctx, "acme")
	_, reencrypted := s.Reencrypt(ctx)
	_, pending := s.Pending(ctx)
	for name, err := range map[string]error{"Signing": signing, "Public": public, "Rotate": s.Rotate(ctx, "acme"), "DeleteExpired": s.DeleteExpired(ctx), "Reencrypt": reencrypted, "Pending": pending} {
		if err == nil || errors.Is(err, keys.ErrNotFound) {
			t.Errorf("%s = %v", name, err)
		}
	}
}

func TestWrongEncryptionKeyIsReportedWithoutKeyMaterial(t *testing.T) {
	s, pool := setup(t)
	ctx := context.Background()
	sign(t, s, "acme")
	_, err := store(t, pool, 2).Signing(ctx, "acme")
	if err == nil || !strings.Contains(err.Error(), "TUGRA_ENCRYPTION_DECRYPT_KEYS") {
		t.Fatalf("err = %v, want a message that names the settings of the keys", err)
	}
	for _, secret := range []string{string(bytes.Repeat([]byte{2}, 32)), base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))} {
		if strings.Contains(err.Error(), secret) {
			t.Error("the error holds key material")
		}
	}
	// Public keys need no encryption key, so tokens stay verifiable.
	if _, err := store(t, pool, 2).Public(ctx, "acme"); err != nil {
		t.Errorf("Public with another key: %v", err)
	}
}

// The documented rotation, with replicas of two consecutive steps running at
// the same time.
func TestEncryptionKeyRotationWithTwoReplicas(t *testing.T) {
	original, pool := setup(t)
	ctx := context.Background()
	before := sign(t, original, "acme")
	sign(t, original, "globex")
	if err := original.Rotate(ctx, "globex"); err != nil { // a retired key as well
		t.Fatal(err)
	}
	pending := func(s *keys.Store) int64 {
		t.Helper()
		n, err := s.Pending(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	reencrypt := func(s *keys.Store) int {
		t.Helper()
		n, err := s.Reencrypt(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Step 1: every replica can read the new key, the old one still encrypts.
	step1 := store(t, pool, 1, 2)
	if n := reencrypt(step1); n != 0 || pending(step1) != 0 {
		t.Fatalf("step 1 moved %d values", n)
	}
	sign(t, original, "acme")
	sign(t, step1, "acme")

	// Step 2: the new key encrypts, while step 1 replicas still run.
	step2 := store(t, pool, 2, 1)
	sign(t, step2, "acme") // before anything is re-encrypted
	if n := pending(step2); n != 3 {
		t.Fatalf("pending = %d, want 3", n)
	}
	// Replicas re-encrypt at the same time.
	var moved sync.Map
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			n, err := store(t, pool, 2, 1).Reencrypt(ctx)
			if err != nil {
				t.Error(err)
			}
			moved.Store(i, n)
		})
	}
	wg.Wait()
	total := 0
	moved.Range(func(_, n any) bool { total += n.(int); return true })
	if total != 3 || pending(step2) != 0 {
		t.Fatalf("moved %d values with %d left, want 3 and 0", total, pending(step2))
	}
	sign(t, step1, "acme") // a replica of step 1 still signs

	// Step 4: the old key is gone.
	done := store(t, pool, 2)
	current := sign(t, done, "acme")
	sign(t, done, "globex")
	if !verifies(t, done, "acme", before) || !verifies(t, done, "acme", current) {
		t.Fatal("tokens must verify across the rotation: the signing keys themselves do not change")
	}
}

func TestReencryptReportsValuesOfAnUnknownKey(t *testing.T) {
	s, pool := setup(t)
	ctx := context.Background()
	sign(t, s, "acme")
	sign(t, store(t, pool, 3), "globex") // a key that the rotation does not know

	rotated := store(t, pool, 2, 1)
	n, err := rotated.Reencrypt(ctx)
	if n != 1 || err == nil || !strings.Contains(err.Error(), "globex") || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("Reencrypt = %d, %v", n, err)
	}
	for _, fill := range []byte{1, 2, 3} {
		if key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32)); strings.Contains(err.Error(), key) {
			t.Fatal("the error holds a key")
		}
	}
	if left, err := rotated.Pending(ctx); err != nil || left != 1 {
		t.Fatalf("Pending = %d, %v", left, err)
	}
	sign(t, rotated, "acme")
}
