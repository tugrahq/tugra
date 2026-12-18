-- name: LockTenant :one
-- Serializes rotations of one tenant without blocking inserts that reference it.
SELECT id FROM tenants WHERE id = $1 FOR NO KEY UPDATE;

-- name: TenantExists :one
SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1);

-- name: ActiveSigningKey :one
SELECT kid, private_key FROM signing_keys WHERE tenant_id = $1 AND retired_at IS NULL;

-- name: CreateSigningKey :exec
INSERT INTO signing_keys (tenant_id, kid, private_key, public_key) VALUES ($1, $2, $3, $4)
ON CONFLICT (tenant_id) WHERE retired_at IS NULL DO NOTHING;

-- name: RetireSigningKey :exec
UPDATE signing_keys SET retired_at = now() WHERE tenant_id = $1 AND retired_at IS NULL;

-- name: PublishedSigningKeys :many
SELECT kid, public_key FROM signing_keys
WHERE tenant_id = @tenant_id AND (retired_at IS NULL OR retired_at > now() - make_interval(secs => @retention_seconds::float8))
ORDER BY created_at DESC, kid;

-- name: DeleteExpiredSigningKeys :exec
DELETE FROM signing_keys
WHERE tenant_id = @tenant_id AND retired_at <= now() - make_interval(secs => @retention_seconds::float8);

-- name: PurgeExpiredSigningKeys :execrows
-- Maintenance across all tenants: a retired key that is no longer published has no use.
DELETE FROM signing_keys WHERE retired_at <= now() - make_interval(secs => @retention_seconds::float8);
