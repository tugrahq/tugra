-- name: CreateTenant :exec
INSERT INTO tenants (id, name) VALUES ($1, $2);

-- name: LockInitialAdmin :exec
-- Held until the transaction ends, so that replicas starting together take turns.
SELECT pg_advisory_xact_lock(hashtext('tugra.initial_admin'));

-- name: HasUsers :one
SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1);

-- name: CreateUser :one
INSERT INTO users (tenant_id, email, username, password_hash, name, metadata, state)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING *;

-- name: GetUser :one
SELECT * FROM users WHERE tenant_id = $1 AND id = $2;

-- name: UpdateUser :one
UPDATE users SET email = $3, username = $4, name = $5, metadata = $6, updated_at = now()
WHERE tenant_id = $1 AND id = $2 AND state <> 'deleted'
RETURNING *;

-- name: LockUser :one
SELECT state FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE;

-- name: AnonymizeUser :exec
UPDATE users SET state = 'deleted', email = NULL, username = NULL, password_hash = NULL,
    name = '', metadata = '{}', updated_at = now()
WHERE tenant_id = $1 AND id = $2;

-- name: LockActiveUsers :many
SELECT id FROM users WHERE tenant_id = $1 AND state = 'active' ORDER BY id FOR UPDATE;

-- name: SetUserState :exec
UPDATE users SET state = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2;
