-- +goose NO TRANSACTION
-- +goose Up
-- The audit log API filters by time, action, outcome, actor and target, always
-- inside one tenant and newest first (by id). Each index ends in id, so a page
-- is read in order and stops at the limit. Built without blocking writes: an
-- event that waits for a lock is lost after its write times out. If a build is
-- interrupted it leaves an invalid index that has to be dropped by hand first.
CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_events_by_time ON audit_events (tenant_id, at, id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_events_by_action ON audit_events (tenant_id, action, id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_events_by_outcome ON audit_events (tenant_id, outcome, id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_events_by_actor ON audit_events (tenant_id, actor_id, id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_events_by_target ON audit_events (tenant_id, target_type, target_id, id);

-- +goose Down
DROP INDEX IF EXISTS audit_events_by_target;
DROP INDEX IF EXISTS audit_events_by_actor;
DROP INDEX IF EXISTS audit_events_by_outcome;
DROP INDEX IF EXISTS audit_events_by_action;
DROP INDEX IF EXISTS audit_events_by_time;
