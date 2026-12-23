package db

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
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

func TestMigrationLockIsHeldByATransactionAndReleased(t *testing.T) {
	ctx := context.Background()
	pool, err := Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() { _ = sqlDB.Close() }()
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	l := &txLocker{}
	if err := l.SessionLock(ctx, conn); err != nil {
		t.Fatal(err)
	}
	// Another connection cannot take the lock, in either flavour, while it is held.
	var got bool
	if err := pool.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", migrationLockID).Scan(&got); err != nil || got {
		t.Fatalf("lock taken twice: got %v, err %v", got, err)
	}
	if err := l.SessionUnlock(ctx, conn); err != nil {
		t.Fatal(err)
	}
	// Free again, for both flavours: the unlock left nothing behind.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var free bool
	if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", migrationLockID).Scan(&free); err != nil || !free {
		t.Fatalf("lock not free after the unlock: %v, err %v", free, err)
	}
	if err := l.SessionUnlock(ctx, conn); err != nil {
		t.Fatalf("a second unlock must do nothing: %v", err)
	}
}

func TestMigrationLockWaitsForTheHolder(t *testing.T) {
	ctx := context.Background()
	pool, err := Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() { _ = sqlDB.Close() }()
	c1, _ := sqlDB.Conn(ctx)
	c2, _ := sqlDB.Conn(ctx)
	defer func() { _ = c1.Close(); _ = c2.Close() }()

	first, second := &txLocker{}, &txLocker{}
	if err := first.SessionLock(ctx, c1); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- second.SessionLock(ctx, c2) }()
	select {
	case err := <-done:
		t.Fatalf("second replica got the lock while the first holds it: %v", err)
	case <-time.After(1200 * time.Millisecond):
	}
	if err := first.SessionUnlock(ctx, c1); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second replica did not get the lock after the release")
	}
	if err := second.SessionUnlock(ctx, c2); err != nil {
		t.Fatal(err)
	}
}

func TestMigrationLockGivesUp(t *testing.T) {
	ctx := context.Background()
	pool, err := Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() { _ = sqlDB.Close() }()
	c1, _ := sqlDB.Conn(ctx)
	c2, _ := sqlDB.Conn(ctx)
	defer func() { _ = c1.Close() }()

	holder := &txLocker{}
	if err := holder.SessionLock(ctx, c1); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.SessionUnlock(ctx, c1) }()

	oldPoll, oldWait := lockPollInterval, lockWait
	defer func() { lockPollInterval, lockWait = oldPoll, oldWait }()
	lockPollInterval, lockWait = 10*time.Millisecond, 50*time.Millisecond
	if err := (&txLocker{}).SessionLock(ctx, c2); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("want a timeout, got %v", err)
	}

	lockWait = time.Minute
	cancelled, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	if err := (&txLocker{}).SessionLock(cancelled, c2); err == nil {
		t.Fatal("want the error of the context")
	}

	_ = c2.Close()
	if err := (&txLocker{}).SessionLock(ctx, c2); err == nil {
		t.Fatal("want an error on a closed connection")
	}
}
