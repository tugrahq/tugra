-- name: AddAuthorizationCode :exec
INSERT INTO authorization_codes (tenant_id, hash, client_id, user_id, sso_session_id, redirect_uri, scopes, nonce, code_challenge, auth_time, expires_at)
VALUES (@tenant_id, @hash, @client_id, @user_id, @sso_session_id, @redirect_uri, @scopes, @nonce, @code_challenge, @auth_time, now() + make_interval(secs => @ttl_seconds::float8));

-- name: ConsumeAuthorizationCode :one
-- Marks the code as used and returns it, in one statement, so that of any
-- number of concurrent requests with the same code exactly one gets a row.
UPDATE authorization_codes SET consumed_at = now()
WHERE tenant_id = @tenant_id AND hash = @hash AND consumed_at IS NULL AND expires_at > now()
RETURNING client_id, user_id, sso_session_id, redirect_uri, scopes, nonce, code_challenge, auth_time, session_id;

-- name: GetUsedAuthorizationCode :one
-- Finds a code that was used before, to tell a second use from an unknown code.
SELECT client_id, user_id, sso_session_id, redirect_uri, scopes, nonce, code_challenge, auth_time, session_id FROM authorization_codes
WHERE tenant_id = @tenant_id AND hash = @hash AND consumed_at IS NOT NULL;

-- name: LinkAuthorizationCode :execrows
-- Records the client session that the use of the code started. Only a used code
-- takes it, and only once.
UPDATE authorization_codes SET session_id = @session_id
WHERE tenant_id = @tenant_id AND hash = @hash AND consumed_at IS NOT NULL AND session_id IS NULL;

-- name: PurgeAuthorizationCodes :execrows
-- Runs over all tenants. A code that was not used is useless once it expired. A
-- used one is kept for a day, so that its reuse is still found.
DELETE FROM authorization_codes
WHERE (consumed_at IS NULL AND expires_at <= now())
   OR expires_at < now() - make_interval(secs => @retention_seconds::float8);
