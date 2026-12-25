-- name: GetUserPhone :one
SELECT phone, verified FROM user_phones WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: LockUserPhone :one
-- Holds the row until the change is written.
SELECT phone, verified FROM user_phones WHERE tenant_id = @tenant_id AND user_id = @user_id FOR UPDATE;

-- name: SetUserPhone :exec
-- A number that is set is not verified, also when it is the same one again.
INSERT INTO user_phones (tenant_id, user_id, phone) VALUES (@tenant_id, @user_id, @phone)
ON CONFLICT (tenant_id, user_id) DO UPDATE SET phone = EXCLUDED.phone, verified = false, verified_at = NULL;

-- name: DeleteUserPhone :execrows
DELETE FROM user_phones WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: VerifyUserPhone :execrows
-- Fails with a unique violation when another user of the tenant verified the
-- number first.
UPDATE user_phones SET verified = true, verified_at = now()
WHERE tenant_id = @tenant_id AND user_id = @user_id AND phone = @phone AND NOT verified;

-- name: PhoneVerifiedByOther :one
SELECT count(*) FROM user_phones
WHERE tenant_id = @tenant_id AND phone = @phone AND verified AND user_id <> @user_id;

-- name: PutPhoneCode :exec
-- One open code per user: a new one replaces the old one.
INSERT INTO phone_codes (tenant_id, user_id, phone, code_hash, expires_at)
VALUES (@tenant_id, @user_id, @phone, @code_hash, now() + make_interval(secs => @ttl_seconds::float8))
ON CONFLICT (tenant_id, user_id) DO UPDATE
SET phone = EXCLUDED.phone, code_hash = EXCLUDED.code_hash, failures = 0, created_at = now(), expires_at = EXCLUDED.expires_at;

-- name: LockPhoneCode :one
-- The row lock makes the tries count one after the other, also on two replicas.
SELECT phone, code_hash, failures FROM phone_codes
WHERE tenant_id = @tenant_id AND user_id = @user_id AND expires_at > now()
FOR UPDATE;

-- name: FailPhoneCode :exec
UPDATE phone_codes SET failures = failures + 1 WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: DeletePhoneCode :execrows
DELETE FROM phone_codes WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: PurgePhoneCodes :execrows
-- Runs over all tenants.
DELETE FROM phone_codes WHERE expires_at <= now();

-- name: ListUserPhones :many
SELECT user_id, phone, verified FROM user_phones
WHERE tenant_id = @tenant_id AND user_id = ANY(@user_ids::uuid[]);
