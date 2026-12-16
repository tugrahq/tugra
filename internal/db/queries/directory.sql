-- name: CreateTenant :exec
INSERT INTO tenants (id, name) VALUES ($1, $2);

-- name: LockInitialAdmin :exec
-- Held until the transaction ends, so that replicas starting together take turns.
SELECT pg_advisory_xact_lock(hashtext('tugra.initial_admin'));

-- name: HasUsers :one
SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1);

-- name: CreateUser :exec
INSERT INTO users (tenant_id, email, username, password_hash) VALUES ($1, $2, $3, $4);

-- name: LockActiveUsers :many
SELECT id FROM users WHERE tenant_id = $1 AND state = 'active' ORDER BY id FOR UPDATE;

-- name: SetUserState :execrows
UPDATE users SET state = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2;
