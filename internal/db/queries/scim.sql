-- name: CreateSCIMUser :one
INSERT INTO users (tenant_id, email, username, name, external_id, state)
VALUES (@tenant_id, @email, @username, @name, @external_id, @state)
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
