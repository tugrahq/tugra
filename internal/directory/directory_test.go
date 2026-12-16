package directory

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/password"
)

var (
	ctx     = context.Background()
	discard = slog.New(slog.DiscardHandler)
	admin   = Admin{Email: "Root@Example.com", Password: "a long enough password"}
)

func database(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := db.Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool
}

func count(t *testing.T, pool *pgxpool.Pool, query string) (n int) {
	t.Helper()
	if err := pool.QueryRow(ctx, query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCreateTenant(t *testing.T) {
	pool := database(t)
	if err := CreateTenant(ctx, pool, "acme", "Acme Inc"); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "SELECT count(*) FROM tenants WHERE id = 'acme'") != 1 {
		t.Fatal("tenant not stored")
	}
	for name, id := range map[string]string{"duplicate": "acme", "reserved": "system", "invalid": "A B"} {
		if err := CreateTenant(ctx, pool, id, "x"); err == nil {
			t.Errorf("%s id accepted", name)
		}
	}
	if _, err := pool.Exec(ctx, "UPDATE tenants SET id = 'other' WHERE id = 'acme'"); err == nil {
		t.Error("tenant id is not immutable")
	}
}

func TestInitialAdminIsCreatedOnce(t *testing.T) {
	pool := database(t)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := EnsureInitialAdmin(ctx, pool, admin, discard); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	later := Admin{Email: "other@example.com", Username: "root", Password: "a different password"}
	if err := EnsureInitialAdmin(ctx, pool, later, discard); err != nil {
		t.Fatal(err)
	}
	var email, hash string
	if err := pool.QueryRow(ctx, "SELECT email, password_hash FROM users WHERE tenant_id = 'system'").Scan(&email, &hash); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "SELECT count(*) FROM users") != 1 || email != "root@example.com" || !password.Verify(hash, admin.Password) {
		t.Errorf("administrator was duplicated or overwritten: %q", email)
	}
}

func TestInitialAdminSettings(t *testing.T) {
	pool := database(t)
	if err := EnsureInitialAdmin(ctx, pool, Admin{}, discard); err != nil {
		t.Fatalf("no settings: %v", err)
	}
	for name, a := range map[string]Admin{
		"no password":    {Username: "root"},
		"short password": {Username: "root", Password: "short"},
		"no identifier":  {Password: "a long enough password"},
		"bad email":      {Email: "nope", Password: "a long enough password"},
	} {
		if err := EnsureInitialAdmin(ctx, pool, a, discard); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if count(t, pool, "SELECT count(*) FROM users") != 0 {
		t.Error("a rejected administrator was stored")
	}
}

func TestLastSystemAdminStays(t *testing.T) {
	pool := database(t)
	if err := EnsureInitialAdmin(ctx, pool, admin, discard); err != nil {
		t.Fatal(err)
	}
	var first, second pgtype.UUID
	if err := pool.QueryRow(ctx, "SELECT id FROM users").Scan(&first); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"suspended", "deleted"} {
		if err := SetState(ctx, pool, SystemTenant, first, state); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("%s: err = %v", state, err)
		}
	}
	err := pool.QueryRow(ctx, "INSERT INTO users (tenant_id, username) VALUES ('system', 'two') RETURNING id").Scan(&second)
	if err != nil {
		t.Fatal(err)
	}

	// Two administrators suspending each other at once: only one may succeed.
	results := make(chan error, 2)
	for _, id := range []pgtype.UUID{first, second} {
		go func() { results <- SetState(ctx, pool, SystemTenant, id, "suspended") }()
	}
	a, b := <-results, <-results
	if (a == nil) == (b == nil) || (!errors.Is(a, ErrLastAdmin) && !errors.Is(b, ErrLastAdmin)) {
		t.Fatalf("results: %v, %v", a, b)
	}
	if count(t, pool, "SELECT count(*) FROM users WHERE state = 'active'") != 1 {
		t.Fatal("no active administrator left")
	}
	if err := SetState(ctx, pool, "acme", first, "active"); err == nil {
		t.Error("changed a user through another tenant")
	}
}
