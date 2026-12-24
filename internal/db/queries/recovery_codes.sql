-- name: InsertRecoveryCode :exec
INSERT INTO mfa_recovery_codes (tenant_id, user_id, code_hash)
VALUES (@tenant_id, @user_id, @code_hash);

-- name: UseRecoveryCode :execrows
-- A code works once: of two requests with one code, also on two replicas, the
-- delete removes the row for one of them. The hashes are those of the code under
-- every configured key.
DELETE FROM mfa_recovery_codes
WHERE tenant_id = @tenant_id AND user_id = @user_id AND code_hash = ANY(@code_hashes::bytea[]);

-- name: CountRecoveryCodes :one
SELECT count(*) FROM mfa_recovery_codes WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: CountRecoveryCodesOf :many
-- How many codes each of the users has left; users without codes are left out.
SELECT user_id, count(*) AS codes FROM mfa_recovery_codes
WHERE tenant_id = @tenant_id AND user_id = ANY(@user_ids::uuid[])
GROUP BY user_id;

-- name: DeleteRecoveryCodes :execrows
DELETE FROM mfa_recovery_codes WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: PurgeOrphanRecoveryCodes :execrows
-- Runs over all tenants. A replica of the previous release deletes a factor, or
-- a user, without the codes: they belong to no confirmed factor then.
DELETE FROM mfa_recovery_codes c
WHERE NOT EXISTS (
    SELECT 1 FROM totp_factors f
    WHERE f.tenant_id = c.tenant_id AND f.user_id = c.user_id AND f.confirmed_at IS NOT NULL
);
