-- name: LockConfig :exec
-- Held until the transaction ends, so that replicas apply the file one at a time.
SELECT pg_advisory_xact_lock(hashtext('tugra.config'));

-- name: LockConfigShared :exec
-- Held by every change through the API, so that none runs while the file is applied.
SELECT pg_advisory_xact_lock_shared(hashtext('tugra.config'));

-- name: GetConfigRevision :one
SELECT revision FROM config_state WHERE singleton;

-- name: SetConfigRevision :exec
INSERT INTO config_state (singleton, revision) VALUES (true, $1)
ON CONFLICT (singleton) DO UPDATE SET revision = excluded.revision, applied_at = now();

-- name: GetConfigObject :one
SELECT state, digest FROM config_objects WHERE tenant_id = $1 AND kind = $2 AND id = $3;

-- name: SetConfigObject :exec
INSERT INTO config_objects (tenant_id, kind, id, state, digest) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (tenant_id, kind, id) DO UPDATE SET state = excluded.state, digest = excluded.digest;

-- name: DeleteConfigObject :exec
DELETE FROM config_objects WHERE tenant_id = $1 AND kind = $2 AND id = $3;

-- name: OwnedConfigObjects :many
SELECT tenant_id, kind, id FROM config_objects WHERE state = 'owned';

-- name: IsConfigOwned :one
SELECT EXISTS (SELECT 1 FROM config_objects WHERE tenant_id = $1 AND kind = $2 AND id = $3 AND state = 'owned');

-- name: PermissionHeldByOwnedRole :one
SELECT EXISTS (
    SELECT 1 FROM role_permissions rp
    JOIN config_objects co ON co.tenant_id = rp.tenant_id AND co.kind = 'role' AND co.id = rp.role_id AND co.state = 'owned'
    WHERE rp.tenant_id = $1 AND rp.permission = $2);

-- name: RoleHeldByOwnedClient :one
SELECT EXISTS (
    SELECT 1 FROM client_roles cr
    JOIN config_objects co ON co.tenant_id = cr.tenant_id AND co.kind = 'client' AND co.id = cr.client_id AND co.state = 'owned'
    WHERE cr.tenant_id = $1 AND cr.role_id = $2);

-- name: PermissionExists :one
SELECT EXISTS (SELECT 1 FROM permissions WHERE tenant_id = $1 AND name = $2);

-- name: RenameTenant :execrows
UPDATE tenants SET name = $2 WHERE id = $1;

-- name: OwnedConfigIDs :many
-- Which of these objects of one kind the configuration file owns now.
SELECT id FROM config_objects
WHERE tenant_id = @tenant_id AND kind = @kind AND state = 'owned' AND id = ANY(@ids::text[]);

-- name: OwnedConfigTenants :many
-- Which of these tenants the configuration file owns now. The file owns a
-- tenant under the id of the tenant itself.
SELECT tenant_id FROM config_objects
WHERE kind = 'tenant' AND state = 'owned' AND id = tenant_id AND tenant_id = ANY(@tenant_ids::text[]);
