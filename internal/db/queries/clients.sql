-- name: CreateClient :exec
INSERT INTO clients (tenant_id, id, name, public, grants, management_api, audience, disabled)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: GetClient :one
SELECT * FROM clients WHERE tenant_id = $1 AND id = $2;

-- name: LockClient :one
SELECT public FROM clients WHERE tenant_id = $1 AND id = $2 FOR UPDATE;

-- name: UpdateClient :execrows
UPDATE clients SET name = $3, public = $4, grants = $5, management_api = $6, audience = $7,
    disabled = $8, updated_at = now()
WHERE tenant_id = $1 AND id = $2;

-- name: DeleteClient :execrows
DELETE FROM clients WHERE tenant_id = $1 AND id = $2;

-- name: AddClientSecret :exec
INSERT INTO client_secrets (tenant_id, client_id, slot, hash) VALUES ($1, $2, $3, $4);

-- name: ClientSecrets :many
SELECT slot, hash FROM client_secrets WHERE tenant_id = $1 AND client_id = $2;

-- name: RemoveClientSecret :execrows
DELETE FROM client_secrets WHERE tenant_id = $1 AND client_id = $2 AND slot = $3;

-- name: AssignClientRole :exec
INSERT INTO client_roles (tenant_id, client_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING;

-- name: RemoveClientRole :execrows
DELETE FROM client_roles WHERE tenant_id = $1 AND client_id = $2 AND role_id = $3;

-- name: ClientRoles :many
SELECT role_id FROM client_roles WHERE tenant_id = $1 AND client_id = $2 ORDER BY role_id COLLATE "C";

-- name: ClientPermissions :many
SELECT rp.permission
FROM client_roles cr
JOIN role_permissions rp ON rp.tenant_id = cr.tenant_id AND rp.role_id = cr.role_id
WHERE cr.tenant_id = $1 AND cr.client_id = $2
GROUP BY rp.permission
ORDER BY rp.permission COLLATE "C";
