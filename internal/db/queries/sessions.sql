-- name: UserByEmail :one
SELECT * FROM users WHERE tenant_id = $1 AND email = $2;

-- name: UserByUsername :one
SELECT * FROM users WHERE tenant_id = $1 AND username = $2;

-- name: StartSession :one
-- The share lock waits for a concurrent change of the user's state, so a user
-- who has just been suspended gets no session. So does a sign-in that read the
-- user before the sessions of the user ended (session_epoch).
WITH active AS (
    SELECT u.id FROM users u WHERE u.tenant_id = @tenant_id AND u.id = @user_id AND u.state = 'active' AND u.session_epoch = @session_epoch FOR SHARE
)
INSERT INTO sessions (tenant_id, user_id, client_id, amr, idp)
SELECT @tenant_id, active.id, @client_id, @amr::text[], NULLIF(@idp::text, '') FROM active
RETURNING id;

-- name: BumpSessionEpoch :exec
-- A sign-in that is under way gets no session after this.
UPDATE users SET session_epoch = session_epoch + 1 WHERE tenant_id = $1 AND id = $2;

-- name: EndUserSessions :exec
UPDATE sessions SET ended_at = now() WHERE tenant_id = $1 AND user_id = $2 AND ended_at IS NULL;

-- name: EndSession :execrows
UPDATE sessions SET ended_at = now() WHERE tenant_id = $1 AND id = $2 AND client_id = $3 AND ended_at IS NULL;

-- name: ForceEndSession :exec
UPDATE sessions SET ended_at = now() WHERE tenant_id = $1 AND id = $2 AND ended_at IS NULL;

-- name: TenantSettings :one
SELECT refresh_idle_seconds, refresh_max_seconds, sso_idle_seconds, sso_max_seconds, token_metadata_claims, invitation_ttl_seconds, mfa_policy, security_notices, account_page, token_claims, personal_access_tokens, personal_access_token_max_days, personal_access_token_password_change, suspicious_sign_in, scim_email_verified, default_locale FROM tenants WHERE id = $1;

-- name: UpdateTenantSettings :one
-- An empty mfa_policy keeps the MFA policy, and so do an empty security_notices an empty account_page and an empty token_claims, an empty personal_access_tokens, a missing personal_access_token_max_days an empty personal_access_token_password_change an empty suspicious_sign_in, an empty scim_email_verified and an empty default_locale. The previous policy comes back, for the audit log.
UPDATE tenants t SET refresh_idle_seconds = $2, refresh_max_seconds = $3, sso_idle_seconds = $4, sso_max_seconds = $5, token_metadata_claims = $6, page_title = $7, logo = $8, invitation_ttl_seconds = $9, mfa_policy = COALESCE(NULLIF(sqlc.arg(mfa_policy)::text, ''), t.mfa_policy), security_notices = COALESCE(NULLIF(sqlc.arg(security_notices)::text, ''), t.security_notices), account_page = COALESCE(NULLIF(sqlc.arg(account_page)::text, ''), t.account_page), token_claims = COALESCE(NULLIF(sqlc.arg(token_claims)::text, ''), t.token_claims), personal_access_tokens = COALESCE(NULLIF(sqlc.arg(personal_access_tokens)::text, ''), t.personal_access_tokens), personal_access_token_max_days = COALESCE(sqlc.narg(personal_access_token_max_days)::integer, t.personal_access_token_max_days), personal_access_token_password_change = COALESCE(NULLIF(sqlc.arg(personal_access_token_password_change)::text, ''), t.personal_access_token_password_change), suspicious_sign_in = COALESCE(NULLIF(sqlc.arg(suspicious_sign_in)::text, ''), t.suspicious_sign_in), scim_email_verified = COALESCE(NULLIF(sqlc.arg(scim_email_verified)::text, ''), t.scim_email_verified), default_locale = COALESCE(NULLIF(sqlc.arg(default_locale)::text, ''), t.default_locale), updated_at = now()
FROM (SELECT o.id, o.mfa_policy FROM tenants o WHERE o.id = $1) old
WHERE t.id = old.id AND t.id = $1
RETURNING old.mfa_policy AS previous_mfa_policy;

-- name: TenantSecurityNotices :one
SELECT security_notices FROM tenants WHERE id = $1;

-- name: TenantAccountPage :one
SELECT account_page FROM tenants WHERE id = $1;

-- name: EndUserSessionsExcept :exec
-- Every session of the user that is not one of the sign-in in the browser keep.
UPDATE sessions SET ended_at = now()
WHERE tenant_id = $1 AND user_id = $2 AND ended_at IS NULL AND sso_session_id IS DISTINCT FROM sqlc.arg(keep)::uuid;

-- name: TenantMFAPolicy :one
SELECT mfa_policy FROM tenants WHERE id = $1;

-- name: TenantBranding :one
-- Kept apart from TenantSettings: every token issue reads that one, and a logo
-- can be large.
SELECT page_title, logo, default_locale FROM tenants WHERE id = $1;

-- name: AddRefreshToken :exec
INSERT INTO refresh_tokens (tenant_id, hash, session_id) VALUES ($1, $2, $3);

-- name: LockRefreshToken :one
-- The row lock makes concurrent uses of one token take turns.
SELECT rt.session_id, rt.created_at, rt.used_at, rt.successor_sealed,
       s.client_id, s.scopes, s.amr, s.idp, s.user_id, s.created_at AS session_created_at, s.auth_time, s.ended_at, u.state AS user_state, now()::timestamptz AS now,
       -- A session without offline_access ends with the sign-in in the browser
       -- that it came from, also before the maintenance task has ended that.
       (s.sso_session_id IS NULL OR 'offline_access' = ANY (s.scopes) OR EXISTS (
           SELECT 1 FROM sso_sessions ss
           JOIN tenants t ON t.id = ss.tenant_id
           WHERE ss.tenant_id = s.tenant_id AND ss.id = s.sso_session_id AND ss.ended_at IS NULL
             AND ss.last_used_at + make_interval(secs => t.sso_idle_seconds) > now()
             AND ss.created_at + make_interval(secs => t.sso_max_seconds) > now()
       ))::boolean AS sign_in_alive
FROM refresh_tokens rt
JOIN sessions s ON s.tenant_id = rt.tenant_id AND s.id = rt.session_id
JOIN users u ON u.tenant_id = s.tenant_id AND u.id = s.user_id
WHERE rt.tenant_id = $1 AND rt.hash = $2
FOR UPDATE OF rt;

-- name: RefreshTokenSession :one
-- The session of a refresh token, also one that was replaced already, and
-- whether it is still open.
SELECT rt.session_id, s.client_id, s.user_id, (s.ended_at IS NULL)::boolean AS open
FROM refresh_tokens rt
JOIN sessions s ON s.tenant_id = rt.tenant_id AND s.id = rt.session_id
WHERE rt.tenant_id = $1 AND rt.hash = $2;

-- name: UseRefreshToken :exec
UPDATE refresh_tokens SET used_at = now(), successor_sealed = $3 WHERE tenant_id = $1 AND hash = $2;

-- name: ForgetSealedSuccessors :execrows
-- Runs over all tenants.
UPDATE refresh_tokens SET successor_sealed = NULL
WHERE successor_sealed IS NOT NULL AND used_at < now() - make_interval(secs => @grace_seconds::float8);

-- name: DeleteExpiredRefreshTokens :execrows
-- Runs over all tenants. A token older than the idle lifetime of its tenant is
-- refused anyway.
DELETE FROM refresh_tokens rt USING tenants t
WHERE t.id = rt.tenant_id AND rt.created_at < now() - make_interval(secs => t.refresh_idle_seconds);

-- name: SetUserPasswordHash :execrows
UPDATE users SET password_hash = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2 AND state <> 'deleted';

-- name: OpenSessionClient :one
-- The client of a session that has not ended.
SELECT client_id FROM sessions WHERE tenant_id = $1 AND id = $2 AND ended_at IS NULL;

-- name: GetOpenSession :one
-- A session that was started from a sign-in in a browser is open only while that
-- sign-in is, unless it has offline_access. Signing out ends both kinds.
SELECT s.user_id, s.client_id, s.scopes FROM sessions s
LEFT JOIN sso_sessions ss ON ss.tenant_id = s.tenant_id AND ss.id = s.sso_session_id
    AND NOT 'offline_access' = ANY (s.scopes)
WHERE s.tenant_id = $1 AND s.id = $2 AND s.ended_at IS NULL AND ss.ended_at IS NULL;

-- name: GetSessionLink :one
-- A session in any state, for the end session endpoint: a sign-out that was
-- done already is not an error.
SELECT user_id, client_id, sso_session_id FROM sessions WHERE tenant_id = $1 AND id = $2;

-- name: DeleteOldSessions :execrows
-- Runs over all tenants. A session is gone for good once it has ended, or once
-- it is past the longest lifetime of its tenant, for the retention. Its refresh
-- tokens go with it. A session that can still be refreshed is never touched.
DELETE FROM sessions s USING tenants t
WHERE t.id = s.tenant_id
  AND (s.ended_at < now() - make_interval(secs => @retention_seconds::float8)
    OR s.created_at + make_interval(secs => t.refresh_max_seconds) < now() - make_interval(secs => @retention_seconds::float8));

-- name: ListUserSessions :many
-- The open sessions of a user, sign-ins in browsers and sessions of clients, in
-- id order. A client session is listed while it can still be refreshed. Without
-- offline_access it also ends with the sign-in that it belongs to, so the join
-- leaves that out for offline_access sessions. LEAST skips the values of a
-- missing sign-in.
SELECT s.id, 'sso'::text AS kind, ''::text AS client_id, NULL::uuid AS sso_session_id,
       s.created_at, s.last_used_at, s.auth_time,
       LEAST(s.last_used_at + make_interval(secs => t.sso_idle_seconds),
             s.created_at + make_interval(secs => t.sso_max_seconds))::timestamptz AS expires_at
FROM sso_sessions s
JOIN tenants t ON t.id = s.tenant_id
WHERE s.tenant_id = @tenant_id AND s.user_id = @user_id AND s.ended_at IS NULL AND s.id > @after
  AND s.last_used_at + make_interval(secs => t.sso_idle_seconds) > now()
  AND s.created_at + make_interval(secs => t.sso_max_seconds) > now()
UNION ALL
SELECT c.id, 'client'::text, c.client_id, c.sso_session_id,
       c.created_at, used.at, COALESCE(c.auth_time, c.created_at),
       LEAST(used.at + make_interval(secs => t.refresh_idle_seconds),
             c.created_at + make_interval(secs => t.refresh_max_seconds),
             ss.last_used_at + make_interval(secs => t.sso_idle_seconds),
             ss.created_at + make_interval(secs => t.sso_max_seconds))::timestamptz
FROM sessions c
JOIN tenants t ON t.id = c.tenant_id
LEFT JOIN sso_sessions ss ON ss.tenant_id = c.tenant_id AND ss.id = c.sso_session_id
    AND NOT 'offline_access' = ANY (c.scopes)
CROSS JOIN LATERAL (
    SELECT COALESCE(max(rt.created_at), c.created_at)::timestamptz AS at
    FROM refresh_tokens rt WHERE rt.tenant_id = c.tenant_id AND rt.session_id = c.id
) used
WHERE c.tenant_id = @tenant_id AND c.user_id = @user_id AND c.ended_at IS NULL AND ss.ended_at IS NULL AND c.id > @after
  AND used.at + make_interval(secs => t.refresh_idle_seconds) > now()
  AND c.created_at + make_interval(secs => t.refresh_max_seconds) > now()
  AND (ss.id IS NULL OR (ss.last_used_at + make_interval(secs => t.sso_idle_seconds) > now()
                         AND ss.created_at + make_interval(secs => t.sso_max_seconds) > now()))
ORDER BY 1 LIMIT @max_rows;

-- name: EndUserSSOSession :execrows
UPDATE sso_sessions SET ended_at = now() WHERE tenant_id = $1 AND user_id = $2 AND id = $3 AND ended_at IS NULL;

-- name: EndUserClientSession :execrows
UPDATE sessions SET ended_at = now() WHERE tenant_id = $1 AND user_id = $2 AND id = $3 AND ended_at IS NULL;

-- name: EndUserProviderSSOSessions :exec
-- The browser sessions that an identity provider signed in.
UPDATE sso_sessions SET ended_at = now()
WHERE tenant_id = @tenant_id AND user_id = @user_id AND idp = @idp::text AND ended_at IS NULL;

-- name: EndUserProviderSessions :exec
-- The sessions of the clients that an identity provider signed in, directly or
-- through a browser session of the provider. Their refresh tokens end with them.
UPDATE sessions SET ended_at = now()
WHERE sessions.tenant_id = @tenant_id AND sessions.user_id = @user_id AND sessions.ended_at IS NULL
  AND (sessions.idp = @idp::text OR sessions.sso_session_id IN (
      SELECT o.id FROM sso_sessions o WHERE o.tenant_id = sessions.tenant_id AND o.user_id = sessions.user_id AND o.idp = @idp::text));
