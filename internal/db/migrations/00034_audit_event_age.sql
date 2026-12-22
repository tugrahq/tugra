-- +goose NO TRANSACTION
-- +goose Up
-- Retention deletes the oldest events of all tenants, in small batches. The
-- indexes of 00033 start with tenant_id, so this one is by time alone. Built
-- without blocking writes: an event that waits for a lock is lost after its
-- write times out. If a build is interrupted it leaves an invalid index that
-- has to be dropped by hand first.
CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_events_by_age ON audit_events (at, id);

-- +goose Down
DROP INDEX IF EXISTS audit_events_by_age;
