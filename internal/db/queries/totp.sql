-- name: StartTOTPEnrolment :execrows
-- Writes a new secret unless the user has a confirmed factor, which changes
-- nothing.
INSERT INTO totp_factors AS f (tenant_id, user_id, secret)
VALUES (@tenant_id, @user_id, @secret)
ON CONFLICT (tenant_id, user_id) DO UPDATE SET secret = EXCLUDED.secret, created_at = now(), last_used_step = 0
WHERE f.confirmed_at IS NULL;

-- name: TOTPFactor :one
SELECT secret, created_at, confirmed_at, last_used_step FROM totp_factors
WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: ConfirmTOTPFactor :execrows
UPDATE totp_factors SET confirmed_at = now(), last_used_step = @step
WHERE tenant_id = @tenant_id AND user_id = @user_id AND created_at = @created_at
  AND confirmed_at IS NULL;

-- name: UseTOTPStep :execrows
-- A code works once: the step only moves forward, so of two requests with one
-- code, also on two replicas, one changes the row.
UPDATE totp_factors SET last_used_step = @step
WHERE tenant_id = @tenant_id AND user_id = @user_id AND created_at = @created_at
  AND confirmed_at IS NOT NULL AND last_used_step < @step;

-- name: DeleteTOTPFactor :execrows
-- Also used when the user is deleted.
DELETE FROM totp_factors WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: PurgeUnconfirmedTOTPFactors :execrows
-- Runs over all tenants.
DELETE FROM totp_factors
WHERE confirmed_at IS NULL AND created_at <= now() - make_interval(secs => @ttl_seconds::float8);

-- name: PurgeDeletedUserTOTPFactors :execrows
-- Runs over all tenants. A replica of the previous release deletes a user
-- without the factor.
DELETE FROM totp_factors f USING users u
WHERE u.tenant_id = f.tenant_id AND u.id = f.user_id AND u.state = 'deleted';

-- name: TOTPSecretsToReencrypt :many
-- Maintenance across all tenants: the secrets that do not begin like a value of
-- the current encryption key.
SELECT tenant_id, user_id, secret FROM totp_factors
WHERE substring(secret FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea
ORDER BY tenant_id, user_id LIMIT 500;

-- name: CountTOTPSecretsToReencrypt :one
-- Across all tenants.
SELECT count(*) FROM totp_factors
WHERE substring(secret FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea;

-- name: CountTOTPSecretsUnderUnknownKey :one
-- Across all tenants: the values that begin like a value of none of the
-- configured encryption keys. Nothing can read them.
SELECT count(*) FROM totp_factors
WHERE NOT EXISTS (
    SELECT 1 FROM unnest(@known_prefixes::bytea[]) AS known
    WHERE substring(secret FROM 1 FOR octet_length(known)) = known
);

-- name: ReencryptTOTPSecret :execrows
-- Writes only over the value that was read.
UPDATE totp_factors SET secret = @secret
WHERE tenant_id = @tenant_id AND user_id = @user_id AND secret = @previous;

-- name: ConfirmedTOTPUsers :many
-- Which of the users have a factor.
SELECT user_id FROM totp_factors
WHERE tenant_id = @tenant_id AND user_id = ANY(@user_ids::uuid[]) AND confirmed_at IS NOT NULL;
