-- name: IdentityBySubject :one
SELECT id, user_id, issuer FROM user_identities WHERE tenant_id = @tenant_id AND provider = @provider AND subject = @subject;

-- name: InsertIdentity :one
INSERT INTO user_identities (tenant_id, user_id, provider, subject, issuer, email)
VALUES (@tenant_id, @user_id, @provider, @subject, @issuer, sqlc.narg(email))
RETURNING id;

-- name: TouchIdentity :execrows
-- A sign-in with a known identity: when, and the address the provider gave.
UPDATE user_identities SET last_sign_in_at = now(), email = sqlc.narg(email)
WHERE tenant_id = @tenant_id AND id = @id;

-- name: ListUserIdentities :many
SELECT id, provider, email, created_at, last_sign_in_at FROM user_identities
WHERE tenant_id = @tenant_id AND user_id = @user_id ORDER BY created_at, id;

-- name: GetUserIdentity :one
SELECT id FROM user_identities WHERE tenant_id = @tenant_id AND user_id = @user_id AND id = @id;

-- name: CountUserIdentities :one
SELECT count(*) FROM user_identities WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: DeleteUserIdentity :execrows
DELETE FROM user_identities WHERE tenant_id = @tenant_id AND user_id = @user_id AND id = @id;

-- name: DeleteUserIdentities :exec
-- A deleted user keeps no link to a person's account at a provider.
DELETE FROM user_identities WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: DeleteIdentity :exec
-- The identity of a user that turned out to be deleted: a replica of the
-- previous release deletes a user without it.
DELETE FROM user_identities WHERE tenant_id = @tenant_id AND id = @id;

-- name: PurgeDeletedUserIdentities :execrows
-- Runs over all tenants. A replica of the previous release deletes a user
-- without the identities.
DELETE FROM user_identities i USING users u
WHERE u.tenant_id = i.tenant_id AND u.id = i.user_id AND u.state = 'deleted';

-- name: UserByEmailForUpdate :one
SELECT * FROM users WHERE tenant_id = @tenant_id AND email = @email FOR UPDATE;

-- name: CreateSocialUser :one
-- A user that a sign-in with a provider creates: active, with the verified
-- address, and no password, username or roles.
INSERT INTO users (tenant_id, email, name, state, email_verified)
VALUES (@tenant_id, @email, @name, 'active', true)
RETURNING *;

-- name: ActivateInvitedUser :execrows
-- The provider verified the address of the invitation. Whatever else the user
-- row holds stays.
UPDATE users SET state = 'active', email_verified = true, password_hash = NULL, updated_at = now()
WHERE tenant_id = @tenant_id AND id = @id AND state = 'invited';

-- name: ClearUnverifiedAccount :execrows
-- The clean-up of an account whose address was never verified, when an identity
-- is linked to it: nobody can sign in with the password that was set before.
UPDATE users SET password_hash = NULL, email_verified = true, updated_at = now()
WHERE tenant_id = @tenant_id AND id = @id AND state = 'active' AND NOT email_verified;

-- name: AssignDefaultRoles :many
-- The roles that a provider gives to a user it creates. A role that was deleted
-- since the provider was set up is skipped, so a sign-up never fails for it.
INSERT INTO user_roles (tenant_id, user_id, role_id)
SELECT r.tenant_id, @user_id, r.id FROM roles r
WHERE r.tenant_id = @tenant_id AND r.id = ANY(@role_ids::text[])
ON CONFLICT DO NOTHING
RETURNING role_id;
