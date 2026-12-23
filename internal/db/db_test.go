package db

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tugrahq/tugra/internal/dbtest"
)

var discard = slog.New(slog.DiscardHandler)

func TestMigrateFromSeveralReplicasAtOnce(t *testing.T) {
	ctx := context.Background()
	url := dbtest.New(t)
	pool, err := Open(ctx, url, discard)
	if err != nil {
		t.Fatal(err)
	}
	if pool == nil {
		t.Fatal("Open returned no pool")
	}
	defer pool.Close()

	// Every replica has a pool of its own, as in production.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			own, err := Open(ctx, url, discard)
			if err != nil {
				t.Error(err)
				return
			}
			defer own.Close()
			if err := Migrate(ctx, own); err != nil {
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

func TestProbeKeepsOneConnectionAndAnswersWhenThePoolIsBusy(t *testing.T) {
	ctx := context.Background()
	pool, err := Open(ctx, dbtest.New(t)+"&pool_max_conns=3&pool_min_conns=3", discard)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	probe := OpenProbe(ctx, pool)
	defer probe.Close()
	if got := probe.Config().MaxConns; got != 1 {
		t.Fatalf("MaxConns = %d, want 1", got)
	}
	if got := probe.Config().MinConns; got != 0 {
		t.Fatalf("MinConns = %d, want 0", got)
	}
	// Every connection of the pool of requests is held: the probe still answers.
	var held []*pgxpool.Conn
	for range 3 {
		c, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			c.Release()
		}
	}()
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := probe.Ping(pingCtx); err != nil {
		t.Fatalf("the probe waited for the pool of requests: %v", err)
	}
}

func TestMigrateTakesNoSessionOrTransactionLock(t *testing.T) {
	ctx := context.Background()
	pool, err := Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	// Another test package holds an advisory lock in its own database of the
	// same server for the whole run: it must not count here.
	other, err := pgx.Connect(ctx, os.Getenv("TUGRA_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close(ctx) }()
	if _, err := other.Exec(ctx, "SELECT pg_advisory_lock(424242)"); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var advisory, held int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&advisory); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM goose_lock WHERE locked").Scan(&held); err != nil {
		t.Fatal(err)
	}
	if advisory != 0 || held != 0 {
		t.Fatalf("after Migrate: %d advisory locks, %d table locks held", advisory, held)
	}
	// A second run finds nothing to do and takes the lock again.
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateTakesOverTheLockOfACrashedReplica(t *testing.T) {
	ctx := context.Background()
	pool, err := Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	// A replica that died while it held the lock: its lease has run out.
	_, err = pool.Exec(ctx, "UPDATE goose_lock SET locked = true, locked_by = 'dead', lease_expires_at = now() - interval '1 minute'")
	if err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("a lock with an expired lease must not block: %v", err)
	}
}
