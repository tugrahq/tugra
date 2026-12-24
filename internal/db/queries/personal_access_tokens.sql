-- name: CreatePersonalAccessToken :one
INSERT INTO personal_access_tokens (id, tenant_id, user_id, name, secret_hash, scopes, expires_at)
VALUES (@id, @tenant_id, @user_id, @name, @secret_hash, @scopes, @expires_at)
RETURNING *;

-- name: PersonalAccessTokenByID :one
-- The id is the primary key and is globally unique, so the caller reads the
-- tenant of the token from the row and compares it with the realm of the
-- request. The user and the tenant come with it: one read per use.
SELECT p.id, p.tenant_id, p.user_id, p.name, p.secret_hash, p.scopes, p.expires_at, u.state AS user_state, t.personal_access_tokens AS feature
FROM personal_access_tokens p
JOIN users u ON u.tenant_id = p.tenant_id AND u.id = p.user_id
JOIN tenants t ON t.id = p.tenant_id
WHERE p.id = $1;

-- name: ListUserPersonalAccessTokens :many
SELECT * FROM personal_access_tokens WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at, id;

-- name: CountUserPersonalAccessTokens :one
SELECT count(*) FROM personal_access_tokens WHERE tenant_id = $1 AND user_id = $2;

-- name: DeletePersonalAccessToken :execrows
DELETE FROM personal_access_tokens WHERE tenant_id = $1 AND user_id = $2 AND id = $3;

-- name: DeleteUserPersonalAccessTokens :execrows
DELETE FROM personal_access_tokens WHERE tenant_id = $1 AND user_id = $2;

-- name: TouchPersonalAccessToken :one
-- Records a use at most once a minute, so that a busy script does not write at
-- every call. It returns a row only if it wrote, and first says that this is
-- the first use. A call that finds the token deleted or touched a moment ago
-- returns no row.
WITH old AS (
    SELECT o.id, o.last_used_at FROM personal_access_tokens o WHERE o.tenant_id = @tenant_id AND o.id = @token_id FOR UPDATE
)
UPDATE personal_access_tokens t SET last_used_at = now(), last_used_ip = @ip
FROM old
WHERE t.tenant_id = @tenant_id AND t.id = old.id AND (old.last_used_at IS NULL OR old.last_used_at < now() - interval '1 minute')
RETURNING (old.last_used_at IS NULL)::boolean AS first;

-- name: TenantPersonalAccessTokenSettings :one
SELECT personal_access_tokens, personal_access_token_max_days, personal_access_token_password_change FROM tenants WHERE id = $1;
