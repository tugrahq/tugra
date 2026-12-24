-- name: ClaimBackchannelLogout :one
-- Across all tenants: takes the logout that is due the longest, for a host that
-- is not in busy_hosts, and keeps the others off it for the lease, also on other
-- replicas.
UPDATE backchannel_logout_queue SET attempts = attempts + 1, next_attempt_at = now() + make_interval(secs => @lease_seconds::float8)
WHERE (tenant_id, id) = (
    SELECT q.tenant_id, q.id FROM backchannel_logout_queue q
    WHERE q.next_attempt_at <= now() AND q.expires_at > now()
      AND NOT q.host = ANY(@busy_hosts::text[])
    ORDER BY q.next_attempt_at
    LIMIT 1
    FOR UPDATE SKIP LOCKED)
RETURNING tenant_id, id, client_id, user_id, session_id, host, attempts, extract(epoch FROM expires_at - now())::float8 AS seconds_left;

-- name: RetryBackchannelLogout :exec
UPDATE backchannel_logout_queue SET next_attempt_at = now() + make_interval(secs => @delay_seconds::float8)
WHERE tenant_id = @tenant_id AND id = @id;

-- name: DeleteBackchannelLogout :exec
DELETE FROM backchannel_logout_queue WHERE tenant_id = @tenant_id AND id = @id;

-- name: ExpiredBackchannelLogouts :many
-- Runs over all tenants. The logouts that ran out of time before they were
-- sent, and those beyond the limit of a tenant (the oldest first), which are
-- deleted with the answer. A limited number at a time.
WITH over AS (
    SELECT q.tenant_id, q.id FROM (
        SELECT b.tenant_id, b.id, row_number() OVER (PARTITION BY b.tenant_id ORDER BY b.created_at DESC, b.id) AS place
        FROM backchannel_logout_queue b
    ) q WHERE q.place > @max_per_tenant::int
), gone AS (
    SELECT b.tenant_id, b.id FROM backchannel_logout_queue b
    WHERE b.expires_at <= now() OR (b.tenant_id, b.id) IN (SELECT o.tenant_id, o.id FROM over o)
    ORDER BY b.created_at
    LIMIT @max_rows::int
    FOR UPDATE SKIP LOCKED
)
DELETE FROM backchannel_logout_queue d
WHERE (d.tenant_id, d.id) IN (SELECT g.tenant_id, g.id FROM gone g)
RETURNING d.tenant_id, d.client_id, d.user_id, d.session_id, d.attempts, (d.expires_at <= now())::boolean AS expired;

-- name: CountBackchannelLogouts :one
-- Across all tenants: the logouts that wait to be sent.
SELECT count(*) FROM backchannel_logout_queue;
