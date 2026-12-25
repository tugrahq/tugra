-- name: AddOneTimeToken :exec
INSERT INTO one_time_tokens (tenant_id, hash, purpose, subject, data, expires_at)
VALUES (@tenant_id, @hash, @purpose, @subject, @data, now() + make_interval(secs => @ttl_seconds::float8));

-- name: ConsumeOneTimeToken :one
-- Marks the token as used and returns it, in one statement. Of any number of
-- concurrent requests with the same token exactly one gets a row, also across
-- replicas. The purpose is part of the condition, so a token of another
-- purpose is not used up by a wrong request.
UPDATE one_time_tokens SET consumed_at = now()
WHERE tenant_id = @tenant_id AND hash = @hash AND purpose = @purpose
  AND consumed_at IS NULL AND expires_at > now()
RETURNING subject, data, expires_at;

-- name: DeleteSubjectOneTimeTokens :execrows
-- Invalidates the tokens of a subject. Without purposes it takes all of them.
DELETE FROM one_time_tokens
WHERE tenant_id = @tenant_id AND subject = @subject
  AND (cardinality(@purposes::text[]) = 0 OR purpose = ANY (@purposes::text[]));

-- name: PurgeOneTimeTokens :execrows
-- Runs over all tenants.
DELETE FROM one_time_tokens WHERE expires_at <= now() OR consumed_at IS NOT NULL;

-- name: LockOneTimeTokenSubject :exec
-- Serializes the issue of tokens of one purpose for one subject, so that two
-- requests at the same moment cannot both leave a token behind when the older
-- ones are replaced.
SELECT pg_advisory_xact_lock(hashtextextended(@tenant_id::text || E'\x1f' || @subject::text || E'\x1f' || @purpose::text, 0));

-- name: GetOneTimeToken :one
-- Reads a token that can still be consumed, without using it up. The times are
-- the database's.
SELECT subject, data, created_at, now()::timestamptz AS now FROM one_time_tokens
WHERE tenant_id = @tenant_id AND hash = @hash AND purpose = @purpose
  AND consumed_at IS NULL AND expires_at > now();

-- name: DeleteOneTimeToken :execrows
-- Takes back a token of Seen, for an event whose work failed and that its sender
-- may deliver again.
DELETE FROM one_time_tokens WHERE tenant_id = @tenant_id AND hash = @hash AND purpose = @purpose;
