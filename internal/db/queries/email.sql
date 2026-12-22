-- name: LockEmailRecipient :one
-- The address a message to a user goes to. Holds the row until the message is
-- queued, so that a change of the user drops it.
SELECT email::text AS email FROM users
WHERE tenant_id = @tenant_id AND id = @id AND state IN ('invited', 'active') AND email IS NOT NULL
FOR SHARE;

-- name: AddEmail :exec
INSERT INTO email_queue (tenant_id, id, user_id, kind, payload, expires_at)
VALUES (@tenant_id, @id, @user_id, @kind, @payload, now() + make_interval(secs => @ttl_seconds::float8));

-- name: ClaimEmail :one
-- Across all tenants: takes the message that is due the longest, of a tenant
-- that is not in busy_tenants, and keeps the others off it for the lease, also
-- on other replicas.
UPDATE email_queue SET attempts = attempts + 1, next_attempt_at = now() + make_interval(secs => @lease_seconds::float8)
WHERE (tenant_id, id) = (
    SELECT q.tenant_id, q.id FROM email_queue q
    WHERE q.next_attempt_at <= now() AND q.expires_at > now()
      AND NOT q.tenant_id = ANY(@busy_tenants::text[])
    ORDER BY q.next_attempt_at
    LIMIT 1
    FOR UPDATE SKIP LOCKED)
RETURNING tenant_id, id, kind, payload, attempts;

-- name: RetryEmail :exec
UPDATE email_queue SET next_attempt_at = now() + make_interval(secs => @delay_seconds::float8)
WHERE tenant_id = @tenant_id AND id = @id;

-- name: DeleteEmail :exec
DELETE FROM email_queue WHERE tenant_id = @tenant_id AND id = @id;

-- name: DeleteUserEmails :exec
DELETE FROM email_queue WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: DeleteUserLinkEmails :exec
-- The messages of a user that carry a link (verification, reset, invitation).
-- Security notices (kind notice_...) stay: they tell the user about a change
-- and have no link that could go to a wrong address.
DELETE FROM email_queue
WHERE tenant_id = @tenant_id AND user_id = @user_id AND kind NOT LIKE 'notice\_%';

-- name: PurgeExpiredEmails :execrows
-- Runs over all tenants.
DELETE FROM email_queue WHERE expires_at <= now();

-- name: PurgeDeletedUserEmails :execrows
-- Runs over all tenants. A replica of the previous release deletes a user
-- without its queued messages.
DELETE FROM email_queue q USING users u
WHERE u.tenant_id = q.tenant_id AND u.id = q.user_id AND u.state IN ('deleted', 'suspended');

-- name: EmailsToReencrypt :many
-- Maintenance across all tenants: the payloads that do not begin like a value
-- of the current encryption key.
SELECT tenant_id, id, payload FROM email_queue
WHERE substring(payload FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea
ORDER BY next_attempt_at LIMIT 500;

-- name: CountEmailsToReencrypt :one
-- Across all tenants.
SELECT count(*) FROM email_queue
WHERE substring(payload FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea;

-- name: CountEmailsUnderUnknownKey :one
-- Across all tenants: the values that begin like a value of none of the
-- configured encryption keys. Nothing can read them.
SELECT count(*) FROM email_queue
WHERE NOT EXISTS (
    SELECT 1 FROM unnest(@known_prefixes::bytea[]) AS known
    WHERE substring(payload FROM 1 FOR octet_length(known)) = known
);

-- name: ReencryptEmail :execrows
-- Writes only over the value that was read.
UPDATE email_queue SET payload = @payload WHERE tenant_id = @tenant_id AND id = @id AND payload = @previous;
