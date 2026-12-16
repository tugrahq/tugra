package db

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/dbtest"
)

var discard = slog.New(slog.DiscardHandler)

func TestMigrateFromSeveralReplicasAtOnce(t *testing.T) {
	ctx := context.Background()
	pool, err := Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	if pool == nil {
		t.Fatal("Open returned no pool")
	}
	defer pool.Close()

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := Migrate(ctx, pool); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	var applied int
	err = pool.QueryRow(ctx, "SELECT count(*) FROM goose_db_version WHERE version_id = 1").Scan(&applied)
	if err != nil || applied != 1 {
		t.Fatalf("first migration applied %d times, err = %v", applied, err)
	}
}

func TestOpenGivesUpWhenContextEnds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	_, err := Open(ctx, "postgres://user:s3cret@127.0.0.1:1/x", discard)
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), "s3cret") {
		t.Errorf("error leaks the password: %v", err)
	}
}

func TestOpenRejectsInvalidURL(t *testing.T) {
	_, err := Open(context.Background(), "postgres://user:s3cret@host:notaport/x", discard)
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("err = %v, want one without the password", err)
	}
}

func TestMigrateReportsDatabaseErrors(t *testing.T) {
	pool, err := Open(context.Background(), dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	if err := Migrate(context.Background(), pool); err == nil || !strings.HasPrefix(err.Error(), "migrations: ") {
		t.Fatalf("err = %v", err)
	}
}
