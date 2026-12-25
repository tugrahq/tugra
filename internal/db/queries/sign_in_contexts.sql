-- name: SignInContextHistory :one
-- How many contexts of the user are still within the retention, and whether the
-- one given is among them.
SELECT count(*)::int AS total, (count(*) FILTER (WHERE network = @network::text AND agent = @agent::bytea))::int AS known
FROM sign_in_contexts
WHERE tenant_id = @tenant_id AND user_id = @user_id AND last_seen > now() - make_interval(secs => @keep_seconds::float8);

-- name: RememberSignInContext :one
-- Says whether the context is new: xmax is 0 for a row that was inserted, so
-- two sign-ins from one new context at the same moment find one of them new.
INSERT INTO sign_in_contexts (tenant_id, user_id, network, agent)
VALUES (@tenant_id, @user_id, @network, @agent)
ON CONFLICT (tenant_id, user_id, network, agent) DO UPDATE SET last_seen = now()
RETURNING (xmax = 0)::boolean AS inserted;

-- name: TrimSignInContexts :exec
-- Keeps the newest max_rows contexts of the user that are within the retention.
DELETE FROM sign_in_contexts c
WHERE c.tenant_id = @tenant_id AND c.user_id = @user_id
  AND (c.last_seen <= now() - make_interval(secs => @keep_seconds::float8)
       OR (c.network, c.agent) NOT IN (
            SELECT k.network, k.agent FROM sign_in_contexts k
            WHERE k.tenant_id = @tenant_id AND k.user_id = @user_id
            ORDER BY k.last_seen DESC, k.first_seen DESC LIMIT @max_rows::int));

-- name: PurgeSignInContexts :execrows
-- Runs over all tenants: contexts past the retention, and those of deleted
-- users, which a replica of the previous release leaves.
DELETE FROM sign_in_contexts c
WHERE c.last_seen <= now() - make_interval(secs => @keep_seconds::float8)
   OR EXISTS (SELECT 1 FROM users u WHERE u.tenant_id = c.tenant_id AND u.id = c.user_id AND u.state = 'deleted');

-- name: TenantSuspiciousSignIn :one
SELECT suspicious_sign_in FROM tenants WHERE id = $1;

-- name: CountRecentUserEvents :one
-- Events that a user is the actor of, within a window: wrong second factor
-- codes just before a sign-in, or a password reset.
SELECT count(*)::int FROM audit_events
WHERE tenant_id = @tenant_id AND actor_id = @actor_id AND action = @action AND outcome = @outcome
  AND at > now() - make_interval(secs => @window_seconds::float8);
