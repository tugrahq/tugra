// Package db connects to PostgreSQL and keeps its schema up to date.
package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

const (
	connectTimeout = 30 * time.Second
	retryInterval  = time.Second
)

//go:embed migrations/*.sql
var migrations embed.FS

// Open connects to the database, waiting up to connectTimeout for it to become
// reachable. Errors never contain the password.
func Open(ctx context.Context, databaseURL string, logger *slog.Logger) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		// The parser's message can quote the URL, so it is not passed on.
		return nil, errors.New("TUGRA_DATABASE_URL is not a valid PostgreSQL connection string")
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	for {
		err := pool.Ping(ctx)
		if err == nil {
			return pool, nil
		}
		logger.Warn("database not reachable yet", "error", err.Error())
		select {
		case <-ctx.Done():
			pool.Close()
			return nil, fmt.Errorf("database not reachable: %w", err)
		case <-time.After(retryInterval):
		}
	}
}

// OpenProbe opens a pool of one connection for the readiness check, with the
// settings of pool, so that /readyz says "the database answers" and not "a
// connection of the requests is free". It connects when it is first used and
// again after a connection is lost, and it only runs Ping (an empty simple
// query), which a pooler in transaction mode such as PgBouncer passes on
// without pinning a server connection. It costs one more connection per
// replica.
func OpenProbe(ctx context.Context, pool *pgxpool.Pool) *pgxpool.Pool {
	cfg := pool.Config().Copy()
	cfg.MaxConns, cfg.MinConns = 1, 0
	probe, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		// The configuration comes from a pool that ParseConfig made.
		panic(err)
	}
	return probe
}

// Migrate applies the pending migrations. A lock in the table goose_lock makes
// replicas that start together take turns. It is not a PostgreSQL advisory lock
// of the session, which a pooler in transaction mode such as PgBouncer can lose
// or leave on a pooled connection, and it is not held by an open transaction,
// which would make CREATE INDEX CONCURRENTLY of a migration wait for it. The
// holder renews a lease while it works, so the lock of a replica that crashed
// is free after 30 seconds. Every statement is short and independent, so it
// works with a direct connection and behind a pooler.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	files, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return err
	}
	locker, err := lock.NewPostgresTableLocker(lock.WithTableLockTimeout(time.Second, 300))
	if err != nil {
		return err
	}
	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() { _ = sqlDB.Close() }()

	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, files, goose.WithLocker(locker))
	if err != nil {
		return fmt.Errorf("migrations: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("migrations: %w", err)
	}
	return nil
}
