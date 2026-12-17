-- name: InsertAuditEvent :exec
INSERT INTO audit_events (tenant_id, action, outcome, actor_type, actor_id, actor_realm, target_type, target_id, details)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: ListAuditEvents :many
-- Newest first. Pass 0 as the cursor for the first page.
SELECT * FROM audit_events
WHERE tenant_id = @tenant_id AND (@before::bigint = 0 OR id < @before::bigint)
ORDER BY id DESC LIMIT @max_rows::int;
