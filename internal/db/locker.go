package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/pressly/goose/v3/lock"
)

// migrationLockID is the key of the advisory lock that makes replicas take
// turns. It is the key of the session lock of earlier releases, and session and
// transaction locks of one key exclude each other, so a rolling update from an
// earlier release stays safe.
const migrationLockID = lock.DefaultLockID

// lockPollInterval is how long a replica waits between two tries to take the
// lock, and lockWait how long it tries before it gives up.
const (
	lockPollInterval = 500 * time.Millisecond
	lockWait         = 5 * time.Minute
)

// txLocker is a goose session locker that holds a transaction level advisory
// lock instead of a session level one. A pooler in transaction mode such as
// PgBouncer may run the lock and the unlock of a session lock on different
// server connections, which loses the mutual exclusion and leaves the lock on
// a pooled connection. A transaction keeps one server connection from BEGIN to
// COMMIT, so the lock and its release always happen on the same one, and
// PostgreSQL drops the lock by itself when the connection ends.
//
// A replica that waits does not hold a transaction while it waits: every try is
// a transaction of its own that ends at once when the lock is taken by another
// replica, so waiting replicas do not use up server connections of a small
// pool. The replica that holds the lock keeps one server connection busy until
// the migrations are done, and the migrations need one more.
type txLocker struct {
	mu sync.Mutex
	tx *sql.Tx
}

var _ lock.SessionLocker = (*txLocker)(nil)

func (l *txLocker) SessionLock(ctx context.Context, conn *sql.Conn) error {
	// The context of the transaction must outlive this call: ending it would
	// roll the transaction back and drop the lock. Only the wait has a limit.
	deadline := time.Now().Add(lockWait)
	for {
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("migration lock: %w", err)
		}
		var locked bool
		if err := tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock($1)", migrationLockID).Scan(&locked); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration lock: %w", err)
		}
		if locked {
			l.mu.Lock()
			l.tx = tx
			l.mu.Unlock()
			return nil
		}
		_ = tx.Rollback()
		if time.Now().After(deadline) {
			return errors.New("migration lock: another replica holds it for too long")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(lockPollInterval):
		}
	}
}

func (l *txLocker) SessionUnlock(_ context.Context, _ *sql.Conn) error {
	l.mu.Lock()
	tx := l.tx
	l.tx = nil
	l.mu.Unlock()
	if tx == nil {
		return nil
	}
	// The lock goes with the transaction, whether it commits or not.
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("migration unlock: %w", err)
	}
	return nil
}
