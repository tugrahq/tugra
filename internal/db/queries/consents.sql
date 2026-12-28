-- name: GrantConsent :exec
-- The scopes that were granted before stay.
INSERT INTO consents (tenant_id, user_id, client_id, scopes) VALUES ($1, $2, $3, $4)
ON CONFLICT (tenant_id, user_id, client_id) DO UPDATE
SET scopes = ARRAY(SELECT DISTINCT unnest(consents.scopes || excluded.scopes) ORDER BY 1), updated_at = now();

-- name: ConsentScopes :one
SELECT scopes FROM consents WHERE tenant_id = $1 AND user_id = $2 AND client_id = $3;

-- name: LockConsentScopes :one
-- The lock makes a revocation wait until the session that relies on the grant
-- is committed, so that the revocation ends it too.
SELECT scopes FROM consents WHERE tenant_id = $1 AND user_id = $2 AND client_id = $3 FOR SHARE;

-- name: ListConsents :many
SELECT c.client_id, cl.name AS client_name, c.scopes, c.created_at, c.updated_at
FROM consents c
JOIN clients cl ON cl.tenant_id = c.tenant_id AND cl.id = c.client_id
WHERE c.tenant_id = $1 AND c.user_id = $2 AND cl.kind = 'oidc'
ORDER BY c.client_id;

-- name: DeleteConsent :execrows
DELETE FROM consents WHERE tenant_id = $1 AND user_id = $2 AND client_id = $3;

-- name: EndUserClientSessions :exec
UPDATE sessions SET ended_at = now() WHERE tenant_id = $1 AND user_id = $2 AND client_id = $3 AND ended_at IS NULL;

-- name: DeleteUserConsents :exec
-- A deleted user, or an account that was never verified, keeps none.
DELETE FROM consents WHERE tenant_id = @tenant_id AND user_id = @user_id;
