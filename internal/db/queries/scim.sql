-- name: CreateSCIMUser :one
-- email_verified is true when the tenant trusts the identity source for the
-- address, and the user has one.
INSERT INTO users (tenant_id, email, username, name, external_id, state, email_verified)
VALUES (@tenant_id, @email, @username, @name, @external_id, @state, @email_verified)
RETURNING *;

-- name: UpdateSCIMUser :one
-- Replaces what SCIM describes. The metadata stays.
UPDATE users SET email = @email, username = @username, name = @name, external_id = @external_id, updated_at = now()
WHERE tenant_id = @tenant_id AND id = @id AND state <> 'deleted'
RETURNING *;

-- name: ListSCIMUsers :many
-- The filters are all optional and all of them must hold. user_name is the
-- username of a user who has one, else the email address.
SELECT * FROM users
WHERE tenant_id = @tenant_id AND state <> 'deleted'
  AND (sqlc.narg(id)::uuid IS NULL OR id = sqlc.narg(id))
  AND (sqlc.narg(user_name)::text IS NULL OR COALESCE(username, email) = sqlc.narg(user_name))
  AND (sqlc.narg(external_id)::text IS NULL OR external_id = sqlc.narg(external_id))
  AND (sqlc.narg(email)::text IS NULL OR email = sqlc.narg(email))
  AND (sqlc.narg(active)::boolean IS NULL OR (state <> 'suspended') = sqlc.narg(active))
ORDER BY created_at, id OFFSET @skip::bigint LIMIT @max_rows::int;

-- name: CountSCIMUsers :one
SELECT count(*) FROM users
WHERE tenant_id = @tenant_id AND state <> 'deleted'
  AND (sqlc.narg(id)::uuid IS NULL OR id = sqlc.narg(id))
  AND (sqlc.narg(user_name)::text IS NULL OR COALESCE(username, email) = sqlc.narg(user_name))
  AND (sqlc.narg(external_id)::text IS NULL OR external_id = sqlc.narg(external_id))
  AND (sqlc.narg(email)::text IS NULL OR email = sqlc.narg(email))
  AND (sqlc.narg(active)::boolean IS NULL OR (state <> 'suspended') = sqlc.narg(active));

-- name: UserCanSignIn :one
-- Whether a user has a password or a linked account, so that reactivating them
-- makes them active and not invited again.
SELECT password_hash IS NOT NULL
    OR EXISTS (SELECT 1 FROM user_identities i WHERE i.tenant_id = u.tenant_id AND i.user_id = u.id)
FROM users u WHERE u.tenant_id = @tenant_id AND u.id = @id;

-- name: SetUserInvited :exec
UPDATE users SET state = 'invited', updated_at = now() WHERE tenant_id = @tenant_id AND id = @id;

-- name: ListSCIMRoles :many
-- The roles of a tenant as SCIM groups, in id order. role_id and display_name
-- narrow the list; the name is compared in any case.
SELECT id, name, created_at, updated_at FROM roles
WHERE tenant_id = @tenant_id
  AND (sqlc.narg('role_id')::text IS NULL OR id = sqlc.narg('role_id')::text)
  AND (sqlc.narg('display_name')::text IS NULL OR lower(name) = lower(sqlc.narg('display_name')::text))
ORDER BY id COLLATE "C" OFFSET @skip::bigint LIMIT @max_rows::int;

-- name: CountSCIMRoles :one
SELECT count(*) FROM roles
WHERE tenant_id = @tenant_id
  AND (sqlc.narg('role_id')::text IS NULL OR id = sqlc.narg('role_id')::text)
  AND (sqlc.narg('display_name')::text IS NULL OR lower(name) = lower(sqlc.narg('display_name')::text));

-- name: LockSCIMRole :one
-- The row lock keeps two changes of one role apart.
SELECT id, name, created_at, updated_at FROM roles WHERE tenant_id = $1 AND id = $2 FOR UPDATE;

-- name: SCIMRoleMembers :many
-- The users who hold the roles, other than deleted ones.
SELECT ur.role_id, ur.user_id FROM user_roles ur
JOIN users u ON u.tenant_id = ur.tenant_id AND u.id = ur.user_id
WHERE ur.tenant_id = @tenant_id AND ur.role_id = ANY(@role_ids::text[]) AND u.state <> 'deleted'
ORDER BY ur.role_id COLLATE "C", ur.user_id;

-- name: VerifySCIMEmail :one
-- The tenant trusts the identity source for the address. clear is set when the
-- address was not verified before: whoever made the account may know its
-- password, so the password goes with it.
UPDATE users SET email_verified = true, password_hash = CASE WHEN @clear::boolean THEN NULL ELSE password_hash END, updated_at = now()
WHERE tenant_id = @tenant_id AND id = @id AND state <> 'deleted' AND email IS NOT NULL
RETURNING *;

-- name: SCIMUserRoles :many
-- The roles that the users hold, with their names, for the groups attribute.
SELECT ur.user_id, ur.role_id, r.name FROM user_roles ur
JOIN roles r ON r.tenant_id = ur.tenant_id AND r.id = ur.role_id
WHERE ur.tenant_id = @tenant_id AND ur.user_id = ANY(@user_ids::uuid[])
ORDER BY ur.user_id, ur.role_id COLLATE "C";
