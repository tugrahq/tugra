// Package dbtest gives each test its own empty PostgreSQL database.
package dbtest

import (
	"context"
	"crypto/rand"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// New creates a database on the server named by TUGRA_TEST_DATABASE_URL and
// returns its URL. The database is dropped when the test ends. Without the
// variable the test is skipped, except in CI, where it fails.
func New(t *testing.T) string {
	t.Helper()
	server := os.Getenv("TUGRA_TEST_DATABASE_URL")
	if server == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("TUGRA_TEST_DATABASE_URL is not set")
		}
		t.Skip("TUGRA_TEST_DATABASE_URL is not set")
	}
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal("TUGRA_TEST_DATABASE_URL is not a URL")
	}
	name := "test_" + strings.ToLower(rand.Text())
	exec := func(query string) {
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, server)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(ctx) }()
		if _, err := conn.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE DATABASE " + name)
	t.Cleanup(func() { exec("DROP DATABASE " + name + " WITH (FORCE)") })
	u.Path = "/" + name
	return u.String()
}
