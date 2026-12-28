-- name: StartPanelSession :one
-- The share lock waits for a concurrent change of the user's state, so a user
-- who has just been suspended gets no session.
WITH active AS (
    SELECT u.id FROM users u WHERE u.tenant_id = @tenant_id AND u.id = @user_id AND u.state = 'active' AND u.session_epoch = @session_epoch FOR SHARE
)
INSERT INTO panel_sessions (tenant_id, user_id, token_hash, amr)
SELECT @tenant_id, active.id, @token_hash, @amr::text[] FROM active
RETURNING id, created_at;

-- name: FindPanelSession :one
-- The cookie names the session, and the row names the realm. An ended or
-- expired session, and one of a user who is not active, is not found. The times
-- are the database's, so replicas agree.
SELECT s.tenant_id, s.id, s.user_id, s.amr, s.created_at, s.last_used_at
FROM panel_sessions s
JOIN users u ON u.tenant_id = s.tenant_id AND u.id = s.user_id
WHERE s.token_hash = @token_hash
  AND s.ended_at IS NULL AND u.state = 'active'
  AND s.last_used_at + make_interval(secs => @idle_seconds::float8) > now()
  AND s.created_at + make_interval(secs => @max_seconds::float8) > now();

-- name: TouchPanelSession :execrows
-- At most once in a while: the idle timeout is minutes, and a write for every
-- request would only cost.
UPDATE panel_sessions SET last_used_at = now()
WHERE tenant_id = @tenant_id AND id = @id AND ended_at IS NULL
  AND last_used_at < now() - make_interval(secs => @every_seconds::float8);

-- name: EndPanelSession :execrows
UPDATE panel_sessions SET ended_at = now() WHERE tenant_id = $1 AND id = $2 AND ended_at IS NULL;

-- name: EndUserPanelSessions :exec
UPDATE panel_sessions SET ended_at = now() WHERE tenant_id = $1 AND user_id = $2 AND ended_at IS NULL;

-- name: EndExpiredPanelSessions :many
-- Runs over all tenants. Each session that ran out is ended once, also with
-- several replicas, and returned so that the caller can record it.
UPDATE panel_sessions s SET ended_at = now()
WHERE s.ended_at IS NULL
  AND (s.last_used_at + make_interval(secs => @idle_seconds::float8) <= now()
    OR s.created_at + make_interval(secs => @max_seconds::float8) <= now())
RETURNING s.tenant_id, s.id, s.user_id, (s.created_at + make_interval(secs => @max_seconds::float8) <= now())::boolean AS longest;

-- name: DeleteOldPanelSessions :execrows
-- Runs over all tenants.
DELETE FROM panel_sessions WHERE ended_at < now() - make_interval(secs => @retention_seconds::float8);
