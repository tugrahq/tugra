package db

import (
	"context"
	"io/fs"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/tugrahq/tugra/internal/dbtest"
)

func migrated(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := Open(context.Background(), dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := Migrate(context.Background(), pool); err != nil {
		t.Fatal(err)
	}
	return pool
}

func exec(t *testing.T, pool *pgxpool.Pool, query string, args ...any) error {
	t.Helper()
	_, err := pool.Exec(context.Background(), query, args...)
	return err
}

// The migration of social sign-in only adds. What the previous release writes
// and reads has the same shape, so that the image can be rolled back.
func TestSocialMigrationOnlyAdds(t *testing.T) {
	pool := migrated(t)
	ctx := context.Background()
	for _, q := range []string{
		"INSERT INTO tenants (id, name) VALUES ('acme', 'Acme')",
		"INSERT INTO users (tenant_id, id, email, state) VALUES ('acme', '00000000-0000-0000-0000-000000000001', 'ada@example.com', 'active')",
		"INSERT INTO clients (tenant_id, id, name, public, grants, management_api, audience, disabled) VALUES ('acme', 'backend', 'Backend', false, '{client_credentials}', false, '', false)",
		// The previous release names neither identity tables nor the new columns.
		"INSERT INTO sso_sessions (tenant_id, user_id, token_hash) VALUES ('acme', '00000000-0000-0000-0000-000000000001', 'a')",
		"INSERT INTO sessions (tenant_id, user_id, client_id) VALUES ('acme', '00000000-0000-0000-0000-000000000001', 'backend')",
	} {
		if err := exec(t, pool, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	var nullable int
	err := pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'public' AND column_name = 'idp' AND table_name IN ('sessions', 'sso_sessions')
		  AND is_nullable = 'YES' AND column_default IS NULL`).Scan(&nullable)
	if err != nil || nullable != 2 {
		t.Fatalf("nullable idp columns = %d, %v", nullable, err)
	}
	// An identity of a user goes with the user, and the providers with the tenant.
	for _, q := range []string{
		"INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('acme', '00000000-0000-0000-0000-000000000001', 'google', 's1')",
		"INSERT INTO identity_providers (tenant_id, provider, client_id) VALUES ('acme', 'google', 'id')",
	} {
		if err := exec(t, pool, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := exec(t, pool, "DELETE FROM users WHERE id = '00000000-0000-0000-0000-000000000001'"); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM user_identities").Scan(&left); err != nil || left != 0 {
		t.Errorf("identities left after the user: %d, %v", left, err)
	}
}

func TestSocialMigrationConstraints(t *testing.T) {
	pool := migrated(t)
	for _, q := range []string{
		"INSERT INTO tenants (id, name) VALUES ('acme', 'Acme'), ('globex', 'Globex')",
		"INSERT INTO users (tenant_id, id, email, state) VALUES ('acme', '00000000-0000-0000-0000-000000000001', 'ada@example.com', 'active')",
		"INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('acme', '00000000-0000-0000-0000-000000000001', 'google', 's1')",
	} {
		if err := exec(t, pool, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for name, q := range map[string]string{
		"unknown provider":           "INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('acme', '00000000-0000-0000-0000-000000000001', 'GitHub', 's')",
		"same subject twice":         "INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('acme', '00000000-0000-0000-0000-000000000001', 'google', 's1')",
		"empty subject":              "INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('acme', '00000000-0000-0000-0000-000000000001', 'apple', '')",
		"long subject":               "INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('acme', '00000000-0000-0000-0000-000000000001', 'apple', repeat('s', 256))",
		"user of another tenant":     "INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('globex', '00000000-0000-0000-0000-000000000001', 'apple', 's')",
		"provider of unknown tenant": "INSERT INTO identity_providers (tenant_id, provider, client_id) VALUES ('nobody', 'google', 'id')",
		"unknown provider settings":  "INSERT INTO identity_providers (tenant_id, provider, client_id) VALUES ('acme', 'GitHub', 'id')",
		"reserved slug":              "INSERT INTO identity_providers (tenant_id, provider, client_id, issuer) VALUES ('acme', 'oidc', 'id', 'https://x.example')",
		"slug without issuer":        "INSERT INTO identity_providers (tenant_id, provider, client_id) VALUES ('acme', 'github', 'id')",
		"apple without team":         "INSERT INTO identity_providers (tenant_id, provider, client_id, apple_key_id) VALUES ('acme', 'apple', 'id', 'k')",
		"apple without key id":       "INSERT INTO identity_providers (tenant_id, provider, client_id, apple_team_id) VALUES ('acme', 'apple', 'id', 't')",
	} {
		if err := exec(t, pool, q); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := exec(t, pool, "INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('acme', '00000000-0000-0000-0000-000000000001', 'apple', 's1')"); err != nil {
		t.Errorf("the same subject at another provider: %v", err)
	}
	if err := exec(t, pool, "INSERT INTO identity_providers (tenant_id, provider, client_id, apple_team_id, apple_key_id) VALUES ('acme', 'apple', 'id', 't', 'k')"); err != nil {
		t.Errorf("apple: %v", err)
	}
	if err := exec(t, pool, "DELETE FROM identity_providers WHERE tenant_id = 'acme'"); err != nil {
		t.Error(err)
	}
}

// The migration can be taken back, and applied again.
func TestSocialMigrationDownAndUp(t *testing.T) {
	ctx := context.Background()
	pool := migrated(t)
	files, err := fs.Sub(migrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() { _ = sqlDB.Close() }()
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, files)
	if err != nil {
		t.Fatal(err)
	}
	var version int64
	if err := pool.QueryRow(ctx, "SELECT max(version_id) FROM goose_db_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DownTo(ctx, 38); err != nil {
		t.Fatalf("down: %v", err)
	}
	var tables int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_name IN ('identity_providers', 'user_identities')").Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("tables after down = %d, %v", tables, err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM information_schema.columns WHERE column_name = 'idp'").Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("columns after down = %d, %v", tables, err)
	}
	if _, err := provider.Up(ctx); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_name IN ('identity_providers', 'user_identities')").Scan(&tables); err != nil || tables != 2 {
		t.Fatalf("tables after up = %d, %v", tables, err)
	}
}
