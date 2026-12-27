-- name: RegisterAttempt :one
-- Counts an attempt before it is checked, so that attempts made at the same
-- moment cannot all pass. Attempts while locked change nothing, so hammering a
-- locked key does not extend the lock. The attempt over the limit locks the key
-- and is refused. A window or a lock that has ended starts a new window.
INSERT INTO rate_limits AS r (tenant_id, key, attempts, window_start, window_seconds)
VALUES (@tenant_id, @key, 1, now(), CEIL(@window_seconds::float8)::int)
ON CONFLICT (tenant_id, key) DO UPDATE SET
    attempts = CASE
        WHEN r.locked_until > now() THEN r.attempts
        WHEN r.locked_until <= now() OR r.window_start <= now() - make_interval(secs => @window_seconds::float8) THEN 1
        ELSE r.attempts + 1 END,
    window_seconds = CASE WHEN r.locked_until > now() THEN r.window_seconds ELSE CEIL(@window_seconds::float8)::int END,
    window_start = CASE
        WHEN r.locked_until > now() THEN r.window_start
        WHEN r.locked_until <= now() OR r.window_start <= now() - make_interval(secs => @window_seconds::float8) THEN now()
        ELSE r.window_start END,
    locked_until = CASE
        WHEN r.locked_until > now() THEN r.locked_until
        WHEN r.locked_until <= now() OR r.window_start <= now() - make_interval(secs => @window_seconds::float8) THEN NULL
        WHEN r.attempts + 1 > @max_attempts::int THEN now() + make_interval(secs => @lockout_seconds::float8)
        ELSE NULL END
RETURNING COALESCE(CEIL(EXTRACT(EPOCH FROM (locked_until - now()))), 0)::int AS retry_seconds,
    -- True only for the attempt that started the lock: now() is the time of the
    -- transaction, so no later attempt sees a lock that ends a full lockout away.
    COALESCE(locked_until = now() + make_interval(secs => @lockout_seconds::float8), false)::boolean AS lock_started;

-- name: ClearAttempts :exec
DELETE FROM rate_limits WHERE tenant_id = $1 AND key = $2;

-- name: RefundAttempt :exec
UPDATE rate_limits SET attempts = attempts - 1
WHERE tenant_id = $1 AND key = $2 AND attempts > 0 AND locked_until IS NULL;

-- name: ReadCounters :many
-- The live state of counters, without a lock on the rows. A window or a lock
-- that has ended has no attempts.
SELECT key,
    GREATEST(COALESCE(CEIL(EXTRACT(EPOCH FROM (locked_until - now()))), 0), 0)::int AS retry_seconds,
    (CASE WHEN locked_until <= now() OR window_start <= now() - make_interval(secs => window_seconds) THEN 0 ELSE attempts END)::int AS attempts
FROM rate_limits
WHERE tenant_id = @tenant_id AND key = ANY(@keys::bytea[]);

-- name: ClearUnlocked :exec
-- Forgets the failures of a counter, but never lifts a lock that is running.
DELETE FROM rate_limits
WHERE tenant_id = $1 AND key = $2 AND (locked_until IS NULL OR locked_until <= now());

-- name: PurgeRateLimits :execrows
-- Runs over all tenants.
DELETE FROM rate_limits
WHERE window_start + make_interval(secs => window_seconds) <= now()
  AND (locked_until IS NULL OR locked_until <= now());

-- name: KnownSources :many
-- The markers among keys that have not run out. A marker is a row without
-- attempts, written after a right password.
SELECT key FROM rate_limits
WHERE tenant_id = @tenant_id AND key = ANY(@keys::bytea[]) AND attempts = 0
  AND window_start + make_interval(secs => window_seconds) > now();

-- name: MarkKnownSource :exec
INSERT INTO rate_limits (tenant_id, key, attempts, window_start, window_seconds)
VALUES (@tenant_id, @key, 0, now(), @window_seconds::int)
ON CONFLICT (tenant_id, key) DO UPDATE SET attempts = 0, window_start = now(), window_seconds = @window_seconds::int, locked_until = NULL;
