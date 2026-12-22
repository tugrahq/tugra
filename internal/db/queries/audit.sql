-- name: InsertAuditEvent :exec
INSERT INTO audit_events (tenant_id, action, outcome, actor_type, actor_id, actor_realm, target_type, target_id, details)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: ListAuditEvents :many
-- Newest first, by id: the id is the keyset cursor, so a page does not move when
-- events are added. Pass 0 as the cursor for the first page. A filter that is
-- NULL does not apply. The time range is from_at <= at < to_at.
SELECT * FROM audit_events
WHERE tenant_id = @tenant_id
  AND (@before::bigint = 0 OR id < @before::bigint)
  AND (sqlc.narg(from_at)::timestamptz IS NULL OR at >= sqlc.narg(from_at)::timestamptz)
  AND (sqlc.narg(to_at)::timestamptz IS NULL OR at < sqlc.narg(to_at)::timestamptz)
  AND (sqlc.narg(action)::text IS NULL OR action = sqlc.narg(action)::text)
  AND (sqlc.narg(outcome)::text IS NULL OR outcome = sqlc.narg(outcome)::text)
  AND (sqlc.narg(actor_id)::text IS NULL OR actor_id = sqlc.narg(actor_id)::text)
  AND (sqlc.narg(target_type)::text IS NULL OR target_type = sqlc.narg(target_type)::text)
  AND (sqlc.narg(target_id)::text IS NULL OR target_id = sqlc.narg(target_id)::text)
ORDER BY id DESC LIMIT @max_rows::int;


-- name: PurgeAuditEvents :execrows
-- Retention, over all tenants. One small batch, the oldest first. Rows that
-- another replica is deleting right now are skipped, so replicas never wait for
-- each other and never delete a row twice. Writing new events is not blocked.
DELETE FROM audit_events
WHERE id IN (
    SELECT id FROM audit_events
    WHERE at < @cutoff::timestamptz
    ORDER BY at, id
    LIMIT @max_rows::int
    FOR UPDATE SKIP LOCKED
);
