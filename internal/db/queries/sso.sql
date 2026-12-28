-- name: EstablishSSOSession :one
-- The share lock waits for a concurrent change of the user's state, so a user
-- who has just been suspended gets no session.
WITH active AS (
    SELECT u.id FROM users u WHERE u.tenant_id = @tenant_id AND u.id = @user_id AND u.state = 'active' AND u.session_epoch = @session_epoch FOR SHARE
)
INSERT INTO sso_sessions (tenant_id, user_id, token_hash, auth_time, login_context, amr, idp)
-- LEAST ignores a null, so without a time it is now, and it is never later.
SELECT @tenant_id, active.id, @token_hash, LEAST(sqlc.narg(auth_time)::timestamptz, now()), sqlc.narg(login_context)::jsonb, @amr::text[], sqlc.narg(idp)::text FROM active
RETURNING id, auth_time;

-- name: FindSSOSession :one
-- An ended or expired session, and one of a user who is not active, is not
-- found. The times are the database's, so replicas agree.
SELECT s.id, s.user_id, s.auth_time, s.amr, s.idp, now()::timestamptz AS now
FROM sso_sessions s
JOIN users u ON u.tenant_id = s.tenant_id AND u.id = s.user_id
JOIN tenants t ON t.id = s.tenant_id
WHERE s.tenant_id = @tenant_id AND s.token_hash = @token_hash
  AND s.ended_at IS NULL AND u.state = 'active'
  AND s.last_used_at + make_interval(secs => t.sso_idle_seconds) > now()
  AND s.created_at + make_interval(secs => t.sso_max_seconds) > now();

-- name: TouchSSOSession :execrows
UPDATE sso_sessions SET last_used_at = now() WHERE tenant_id = $1 AND id = $2 AND ended_at IS NULL;

-- name: EndSSOSession :execrows
UPDATE sso_sessions SET ended_at = now() WHERE tenant_id = $1 AND id = $2 AND ended_at IS NULL;

-- name: EndSSOClientSessions :exec
-- A session that has ended cannot be refreshed any more.
UPDATE sessions SET ended_at = now() WHERE tenant_id = $1 AND sso_session_id = $2 AND ended_at IS NULL;

-- name: MoveOfflineSessions :exec
-- For a new sign-in of the same user in a browser: the sessions with
-- offline_access of the earlier sign-in move to the new one, so that signing
-- out of that one ends them. Nothing moves to the sign-in of another user, or to
-- one that has ended. The lock waits for a concurrent end.
WITH next AS (
    SELECT n.id, n.user_id FROM sso_sessions n
    WHERE n.tenant_id = @tenant_id AND n.id = @next_id AND n.ended_at IS NULL FOR SHARE
)
UPDATE sessions c SET sso_session_id = next.id
FROM next, sso_sessions p
WHERE p.tenant_id = @tenant_id AND p.id = @previous_id AND p.user_id = next.user_id
  AND c.tenant_id = p.tenant_id AND c.sso_session_id = p.id AND c.ended_at IS NULL
  AND 'offline_access' = ANY (c.scopes);

-- name: EndUserSSOSessions :exec
UPDATE sso_sessions SET ended_at = now() WHERE tenant_id = $1 AND user_id = $2 AND ended_at IS NULL;

-- name: EndUserSSOSessionsExcept :exec
UPDATE sso_sessions SET ended_at = now() WHERE tenant_id = $1 AND user_id = $2 AND id <> sqlc.arg(keep)::uuid AND ended_at IS NULL;

-- name: EndExpiredSSOSessions :execrows
-- Runs over all tenants. Ends the sessions that are past their idle or longest
-- lifetime, with the client sessions that belong to them. Client sessions with
-- offline_access stay open: only their refresh lifetimes limit them. Returns the
-- number of client sessions that ended.
WITH expired AS (
    UPDATE sso_sessions s SET ended_at = now()
    FROM tenants t
    WHERE t.id = s.tenant_id AND s.ended_at IS NULL
      AND (s.last_used_at + make_interval(secs => t.sso_idle_seconds) <= now()
        OR s.created_at + make_interval(secs => t.sso_max_seconds) <= now())
    RETURNING s.tenant_id, s.id
)
UPDATE sessions c SET ended_at = now()
FROM expired e
WHERE c.tenant_id = e.tenant_id AND c.sso_session_id = e.id AND c.ended_at IS NULL
  AND NOT 'offline_access' = ANY (c.scopes);

-- name: DeleteOldSSOSessions :execrows
-- Runs over all tenants. Client sessions keep their rows and lose the link. A
-- session with an open client session stays, so that a sign-out with an ID token
-- of that one still finds every session of the sign-in.
DELETE FROM sso_sessions s
WHERE s.ended_at < now() - make_interval(secs => @retention_seconds::float8)
  AND NOT EXISTS (SELECT 1 FROM sessions c WHERE c.tenant_id = s.tenant_id AND c.sso_session_id = s.id AND c.ended_at IS NULL);

-- name: StartSSOClientSession :one
-- Like StartSession, for a sign-in that belongs to a single sign-on session.
-- Both locks wait for a concurrent end, so a session that has ended gets no
-- client session. The user must own the single sign-on session.
WITH active AS (
    SELECT u.id FROM users u WHERE u.tenant_id = @tenant_id AND u.id = @user_id AND u.state = 'active' FOR SHARE
), sso AS (
    SELECT s.id, s.auth_time, s.amr, s.idp FROM sso_sessions s
    WHERE s.tenant_id = @tenant_id AND s.id = @sso_session_id AND s.user_id = @user_id AND s.ended_at IS NULL FOR SHARE
)
INSERT INTO sessions (tenant_id, user_id, client_id, sso_session_id, auth_time, scopes, amr, idp)
SELECT @tenant_id, active.id, @client_id, sso.id, sso.auth_time, @scopes, sso.amr, sso.idp FROM active, sso
RETURNING id, amr, idp;

-- name: SetSSOSessionAMR :execrows
-- For a session whose user has proved a second factor in it. Only an open
-- session changes.
UPDATE sso_sessions SET amr = @amr::text[] WHERE tenant_id = @tenant_id AND id = @id AND ended_at IS NULL;

-- name: ClearUserLoginContext :exec
-- For a user who is deleted: the sessions stay for a while, the data does not.
UPDATE sso_sessions SET login_context = NULL WHERE tenant_id = $1 AND user_id = $2 AND login_context IS NOT NULL;
