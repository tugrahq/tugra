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

-- name: GetUserForUpdate :one
SELECT * FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE;

-- name: LockUser :one
SELECT state FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE;

-- name: AnonymizeUser :exec
UPDATE users SET state = 'deleted', email = NULL, username = NULL, password_hash = NULL,
    name = '', metadata = '{}', external_id = NULL, updated_at = now()
WHERE tenant_id = $1 AND id = $2;

-- name: LockActiveUsers :many
SELECT id FROM users WHERE tenant_id = $1 AND state = 'active' ORDER BY id FOR UPDATE;

-- name: SetUserState :exec
UPDATE users SET state = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2;

-- name: CreatePermission :exec
INSERT INTO permissions (tenant_id, name) VALUES ($1, $2);

-- name: DeletePermission :execrows
DELETE FROM permissions WHERE tenant_id = $1 AND name = $2;

-- name: CreateRole :exec
INSERT INTO roles (tenant_id, id, name) VALUES ($1, $2, $3);

-- name: UpdateRole :execrows
-- The row lock this takes serializes concurrent updates of one role.
UPDATE roles SET name = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2;

-- name: DeleteRole :execrows
DELETE FROM roles WHERE tenant_id = $1 AND id = $2;

-- name: AddRolePermission :exec
INSERT INTO role_permissions (tenant_id, role_id, permission) VALUES ($1, $2, $3);

-- name: ClearRolePermissions :exec
DELETE FROM role_permissions WHERE tenant_id = $1 AND role_id = $2;

-- name: AssignRole :exec
INSERT INTO user_roles (tenant_id, user_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING;

-- name: RemoveRole :execrows
DELETE FROM user_roles WHERE tenant_id = $1 AND user_id = $2 AND role_id = $3;

-- name: RemoveAllRoles :exec
DELETE FROM user_roles WHERE tenant_id = $1 AND user_id = $2;

-- name: UserRoles :many
SELECT role_id FROM user_roles WHERE tenant_id = $1 AND user_id = $2 ORDER BY role_id COLLATE "C";

-- name: UserPermissions :many
SELECT rp.permission
FROM user_roles ur
JOIN role_permissions rp ON rp.tenant_id = ur.tenant_id AND rp.role_id = ur.role_id
WHERE ur.tenant_id = $1 AND ur.user_id = $2
GROUP BY rp.permission
ORDER BY rp.permission COLLATE "C";

-- name: GetRole :one
SELECT id, name FROM roles WHERE tenant_id = $1 AND id = $2;

-- name: RolePermissions :many
SELECT permission FROM role_permissions WHERE tenant_id = $1 AND role_id = $2 ORDER BY permission COLLATE "C";

-- name: GetTenant :one
SELECT id, name FROM tenants WHERE id = $1;

-- name: ListTenants :many
SELECT id, name FROM tenants WHERE id COLLATE "C" > @after::text AND id <> 'system' ORDER BY id COLLATE "C" LIMIT @max_rows::int;

-- name: ListUsers :many
SELECT * FROM users
WHERE tenant_id = @tenant_id AND id > @after AND state <> 'deleted'
ORDER BY id LIMIT @max_rows::int;

-- name: SearchUsers :many
-- Users whose email, username or name holds the text, in any case. strpos
-- compares plain text, so % and _ in the text are not wildcards. The tenant
-- narrows the scan through the index on (tenant_id, id); a substring has no
-- index of its own.
SELECT * FROM users
WHERE tenant_id = @tenant_id AND id > @after AND state <> 'deleted'
  AND (strpos(lower(COALESCE(email, '')), lower(@q::text)) > 0
    OR strpos(lower(COALESCE(username, '')), lower(@q::text)) > 0
    OR strpos(lower(name), lower(@q::text)) > 0)
ORDER BY id LIMIT @max_rows::int;

-- name: ListRoles :many
SELECT r.id, r.name,
       COALESCE(array_agg(rp.permission ORDER BY rp.permission COLLATE "C") FILTER (WHERE rp.permission IS NOT NULL), '{}')::text[] AS permissions
FROM roles r
LEFT JOIN role_permissions rp ON rp.tenant_id = r.tenant_id AND rp.role_id = r.id
WHERE r.tenant_id = @tenant_id AND r.id COLLATE "C" > @after::text
GROUP BY r.id, r.name
ORDER BY r.id COLLATE "C" LIMIT @max_rows::int;

-- name: ListPermissions :many
SELECT name FROM permissions WHERE tenant_id = @tenant_id AND name COLLATE "C" > @after::text ORDER BY name COLLATE "C" LIMIT @max_rows::int;

-- name: ListClients :many
SELECT * FROM clients WHERE tenant_id = @tenant_id AND id COLLATE "C" > @after::text ORDER BY id COLLATE "C" LIMIT @max_rows::int;

-- name: LockManagement :exec
-- Held until the transaction ends. Management changes that check the escalation
-- rules take turns per tenant, so the rules are checked against what they change.
SELECT pg_advisory_xact_lock(hashtextextended('tugra.management.' || @tenant_id::text, 0));

-- name: MarkEmailVerified :execrows
-- An administrator states that the address of the user is verified.
UPDATE users SET email_verified = true, updated_at = now()
WHERE tenant_id = @tenant_id AND id = @id AND state <> 'deleted' AND email IS NOT NULL;

-- name: ResetUserPassword :one
-- The user chose a new password through a link that was sent to the address
-- with this hash, which also verifies it. It does nothing if the user has
-- another address by now or is not active.
UPDATE users SET password_hash = @password_hash, email_verified = true, updated_at = now()
WHERE tenant_id = @tenant_id AND id = @id AND state = 'active'
  AND sha256(convert_to(email, 'UTF8')) = @address_hash::bytea
RETURNING *;

-- name: VerifyEmailAddress :execrows
-- The user followed a link that was sent to the address with this hash. It does
-- nothing if the user has another address by now or may not sign in.
UPDATE users SET email_verified = true, updated_at = now()
WHERE tenant_id = @tenant_id AND id = @id AND state IN ('invited', 'active')
  AND sha256(convert_to(email, 'UTF8')) = @address_hash::bytea;

-- name: AcceptInvitation :one
-- The invited user chose a password through the link that was sent to the
-- address with this hash, which also verifies it. It does nothing if the user
-- has another address by now or is not invited anymore.
UPDATE users SET password_hash = @password_hash, state = 'active', email_verified = true, updated_at = now()
WHERE tenant_id = @tenant_id AND id = @id AND state = 'invited'
  AND sha256(convert_to(email, 'UTF8')) = @address_hash::bytea
RETURNING *;

-- name: ListInvitations :many
-- The invited users who have a link that still works, in the order of their ids.
SELECT u.id, u.email::text AS email, u.name, t.created_at, t.expires_at,
       ARRAY(SELECT r.role_id FROM user_roles r WHERE r.tenant_id = u.tenant_id AND r.user_id = u.id ORDER BY r.role_id COLLATE "C")::text[] AS roles
FROM users u
JOIN one_time_tokens t ON t.tenant_id = u.tenant_id AND t.subject = u.id::text AND t.purpose = @purpose
WHERE u.tenant_id = @tenant_id AND u.id > @after AND u.state = 'invited'
  AND t.consumed_at IS NULL AND t.expires_at > now()
ORDER BY u.id LIMIT @max_rows::int;

-- name: SetUserLocale :exec
-- The language of the last sign-in in a browser. It is not a change of the user
-- that others see, so updated_at stays.
UPDATE users SET locale = @locale WHERE tenant_id = @tenant_id AND id = @id AND locale <> @locale;

-- name: MessageLocale :one
-- The language of a message to a user: their own, else the default of the tenant.
SELECT COALESCE(NULLIF(u.locale, ''), t.default_locale)::text AS locale
FROM users u JOIN tenants t ON t.id = u.tenant_id
WHERE u.tenant_id = @tenant_id AND u.id = @id;

-- name: TenantAdministrators :many
-- The users who are told that a sensitive setting of the tenant changed: the
-- active ones who may change settings, and every one of the system realm.
SELECT u.id FROM users u
WHERE u.tenant_id = @tenant_id AND u.state = 'active'
  AND (u.tenant_id = 'system' OR EXISTS (
    SELECT 1 FROM user_roles ur
    JOIN role_permissions rp ON rp.tenant_id = ur.tenant_id AND rp.role_id = ur.role_id
    WHERE ur.tenant_id = u.tenant_id AND ur.user_id = u.id AND rp.permission = 'tugra:settings:write'))
ORDER BY u.id
LIMIT 100;
