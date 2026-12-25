-- name: GetSMSSettings :one
SELECT webhook_url, secret FROM sms_settings WHERE tenant_id = @tenant_id;

-- name: SetSMSSettings :exec
INSERT INTO sms_settings (tenant_id, webhook_url, secret) VALUES (@tenant_id, @webhook_url, @secret)
ON CONFLICT (tenant_id) DO UPDATE SET webhook_url = EXCLUDED.webhook_url, secret = EXCLUDED.secret;

-- name: DeleteSMSSettings :execrows
DELETE FROM sms_settings WHERE tenant_id = @tenant_id;

-- name: SMSSecretsToReencrypt :many
-- Maintenance: the secrets that do not begin like a value of the current
-- encryption key.
SELECT tenant_id, secret FROM sms_settings
WHERE substring(secret FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea
ORDER BY tenant_id;

-- name: CountSMSSecretsToReencrypt :one
-- Across all tenants.
SELECT count(*) FROM sms_settings
WHERE substring(secret FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea;

-- name: CountSMSSecretsUnderUnknownKey :one
-- Across all tenants: the values that begin like a value of none of the
-- configured encryption keys. Nothing can read them.
SELECT count(*) FROM sms_settings
WHERE NOT EXISTS (
    SELECT 1 FROM unnest(@known_prefixes::bytea[]) AS known
    WHERE substring(secret FROM 1 FOR octet_length(known)) = known
);

-- name: ReencryptSMSSecret :execrows
-- Writes only over the value that was read.
UPDATE sms_settings SET secret = @secret WHERE tenant_id = @tenant_id AND secret = @previous;

-- name: LockSMSRecipient :one
-- The number a message to a user goes to. Holds the row until the message is
-- queued, so that a change of the number drops it.
SELECT p.phone FROM user_phones p JOIN users u ON u.tenant_id = p.tenant_id AND u.id = p.user_id
WHERE p.tenant_id = @tenant_id AND p.user_id = @user_id AND u.state IN ('invited', 'active')
FOR SHARE OF p;

-- name: AddSMS :exec
INSERT INTO sms_queue (tenant_id, id, user_id, payload, expires_at)
VALUES (@tenant_id, @id, @user_id, @payload, now() + make_interval(secs => @ttl_seconds::float8));

-- name: ClaimSMS :one
-- Across all tenants: takes the message that is due the longest and keeps the
-- others off it for the lease, also on other replicas.
UPDATE sms_queue SET attempts = attempts + 1, next_attempt_at = now() + make_interval(secs => @lease_seconds::float8)
WHERE (tenant_id, id) = (
    SELECT q.tenant_id, q.id FROM sms_queue q
    WHERE q.next_attempt_at <= now() AND q.expires_at > now()
    ORDER BY q.next_attempt_at
    LIMIT 1
    FOR UPDATE SKIP LOCKED)
RETURNING tenant_id, id, payload, attempts;

-- name: RetrySMS :exec
UPDATE sms_queue SET next_attempt_at = now() + make_interval(secs => @delay_seconds::float8)
WHERE tenant_id = @tenant_id AND id = @id;

-- name: DeleteSMS :exec
DELETE FROM sms_queue WHERE tenant_id = @tenant_id AND id = @id;

-- name: DeleteUserSMS :exec
DELETE FROM sms_queue WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: PurgeExpiredSMS :execrows
-- Runs over all tenants.
DELETE FROM sms_queue WHERE expires_at <= now();

-- name: SMSToReencrypt :many
-- Maintenance across all tenants: the payloads that do not begin like a value
-- of the current encryption key.
SELECT tenant_id, id, payload FROM sms_queue
WHERE substring(payload FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea
ORDER BY next_attempt_at LIMIT 500;

-- name: CountSMSToReencrypt :one
-- Across all tenants.
SELECT count(*) FROM sms_queue
WHERE substring(payload FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea;

-- name: CountSMSUnderUnknownKey :one
-- Across all tenants: the values that begin like a value of none of the
-- configured encryption keys. Nothing can read them.
SELECT count(*) FROM sms_queue
WHERE NOT EXISTS (
    SELECT 1 FROM unnest(@known_prefixes::bytea[]) AS known
    WHERE substring(payload FROM 1 FOR octet_length(known)) = known
);

-- name: ReencryptSMS :execrows
-- Writes only over the value that was read.
UPDATE sms_queue SET payload = @payload WHERE tenant_id = @tenant_id AND id = @id AND payload = @previous;
