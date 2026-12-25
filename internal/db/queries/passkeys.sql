-- name: InsertPasskey :one
INSERT INTO passkeys (tenant_id, user_id, credential_id, rp_id, name, credential, sign_count, transports, backup_eligible, backup_state, user_verified)
VALUES (@tenant_id, @user_id, @credential_id, @rp_id, @name, @credential, @sign_count, @transports, @backup_eligible, @backup_state, @user_verified)
RETURNING id, created_at;

-- name: ListPasskeys :many
SELECT id, credential_id, rp_id, name, credential, sign_count, transports, backup_eligible, backup_state, user_verified, clone_warning, created_at, last_used_at
FROM passkeys WHERE tenant_id = @tenant_id AND user_id = @user_id ORDER BY created_at, id;

-- name: GetPasskey :one
SELECT id, credential_id, name FROM passkeys WHERE tenant_id = @tenant_id AND user_id = @user_id AND id = @id;

-- name: CountPasskeys :one
SELECT count(*) FROM passkeys WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: CountPasskeysOf :many
-- How many passkeys each of the users has; users without are left out.
SELECT user_id, count(*) AS passkeys FROM passkeys
WHERE tenant_id = @tenant_id AND user_id = ANY(@user_ids::uuid[])
GROUP BY user_id;

-- name: DeletePasskey :execrows
DELETE FROM passkeys WHERE tenant_id = @tenant_id AND user_id = @user_id AND id = @id;

-- name: DeleteUserPasskeys :exec
-- A deleted user, or an account that was never verified, keeps none.
DELETE FROM passkeys WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: PurgeDeletedUserPasskeys :execrows
-- Runs over all tenants. A replica of the previous release deletes a user
-- without the passkeys.
DELETE FROM passkeys p USING users u
WHERE u.tenant_id = p.tenant_id AND u.id = p.user_id AND u.state = 'deleted';

-- name: PasskeyRelyingParties :many
-- Runs over all tenants: the relying party IDs that credentials were made for.
SELECT DISTINCT rp_id FROM passkeys;
