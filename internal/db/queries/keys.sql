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

-- name: SigningKeysToReencrypt :many
-- Maintenance across all tenants: the private keys that do not begin like a
-- value of the current encryption key.
SELECT tenant_id, kid, private_key FROM signing_keys
WHERE substring(private_key FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea
ORDER BY tenant_id, kid;

-- name: CountSigningKeysToReencrypt :one
-- Across all tenants.
SELECT count(*) FROM signing_keys
WHERE substring(private_key FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea;

-- name: CountSigningKeysUnderUnknownKey :one
-- Across all tenants: the values that begin like a value of none of the
-- configured encryption keys. Nothing can read them.
SELECT count(*) FROM signing_keys
WHERE NOT EXISTS (
    SELECT 1 FROM unnest(@known_prefixes::bytea[]) AS known
    WHERE substring(private_key FROM 1 FOR octet_length(known)) = known
);

-- name: ReencryptSigningKey :execrows
-- Writes only over the value that was read, so that replicas do not get in each
-- other's way.
UPDATE signing_keys SET private_key = @private_key
WHERE tenant_id = @tenant_id AND kid = @kid AND private_key = @previous;
