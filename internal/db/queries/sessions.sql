-- name: UserByEmail :one
SELECT * FROM users WHERE tenant_id = $1 AND email = $2;

-- name: UserByUsername :one
SELECT * FROM users WHERE tenant_id = $1 AND username = $2;

-- name: StartSession :one
-- The share lock waits for a concurrent change of the user's state, so a user
-- who has just been suspended gets no session.
WITH active AS (
    SELECT u.id FROM users u WHERE u.tenant_id = @tenant_id AND u.id = @user_id AND u.state = 'active' FOR SHARE
)
INSERT INTO sessions (tenant_id, user_id, client_id)
SELECT @tenant_id, active.id, @client_id FROM active
RETURNING id;

-- name: EndUserSessions :exec
UPDATE sessions SET ended_at = now() WHERE tenant_id = $1 AND user_id = $2 AND ended_at IS NULL;
