-- name: CreateClient :exec
INSERT INTO clients (tenant_id, id, name, public, grants, management_api, audience, disabled,
    redirect_uris, post_logout_redirect_uris, scopes, login_url, login_client,
    backchannel_logout_uri, backchannel_logout_session_required, require_consent)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16);

-- name: GetClient :one
-- The reader of every OAuth path: a client of another kind (SAML) is not found.
SELECT * FROM clients WHERE tenant_id = $1 AND id = $2 AND kind = 'oidc';

-- name: GetClientAnyKind :one
-- The one generic reader, for the management API only.
SELECT * FROM clients WHERE tenant_id = $1 AND id = $2;

-- name: ClientIsPublic :one
SELECT public FROM clients WHERE tenant_id = $1 AND id = $2 AND kind = 'oidc';

-- name: ClientIsLoginClient :one
SELECT EXISTS (SELECT 1 FROM clients WHERE tenant_id = $1 AND login_client = $2);

-- name: LockClient :one
SELECT public FROM clients WHERE tenant_id = $1 AND id = $2 AND kind = 'oidc' FOR UPDATE;

-- name: UpdateClient :execrows
UPDATE clients SET name = $3, public = $4, grants = $5, management_api = $6, audience = $7,
    disabled = $8, redirect_uris = $9, post_logout_redirect_uris = $10, scopes = $11,
    login_url = $12, login_client = $13, backchannel_logout_uri = $14, backchannel_logout_session_required = $15, require_consent = $16, updated_at = now()
WHERE tenant_id = $1 AND id = $2 AND kind = 'oidc';

-- name: DeleteClient :execrows
DELETE FROM clients WHERE tenant_id = $1 AND id = $2 AND kind = 'oidc';

-- name: AddClientSecret :exec
INSERT INTO client_secrets (tenant_id, client_id, slot, hash) VALUES ($1, $2, $3, $4);

-- name: ClientSecrets :many
SELECT slot, hash FROM client_secrets WHERE tenant_id = $1 AND client_id = $2;

-- name: RemoveClientSecret :execrows
DELETE FROM client_secrets WHERE tenant_id = $1 AND client_id = $2 AND slot = $3;

-- name: AssignClientRole :exec
INSERT INTO client_roles (tenant_id, client_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING;

-- name: RemoveClientRole :execrows
DELETE FROM client_roles WHERE tenant_id = $1 AND client_id = $2 AND role_id = $3;

-- name: ClientRoles :many
SELECT role_id FROM client_roles WHERE tenant_id = $1 AND client_id = $2 ORDER BY role_id COLLATE "C";

-- name: ClientPermissions :many
SELECT rp.permission
FROM client_roles cr
JOIN role_permissions rp ON rp.tenant_id = cr.tenant_id AND rp.role_id = cr.role_id
WHERE cr.tenant_id = $1 AND cr.client_id = $2
GROUP BY rp.permission
ORDER BY rp.permission COLLATE "C";

-- name: ClientRedirectURIs :many
-- The redirect URIs of every client that can be signed in to, for the CORS
-- check of a preflight request, which does not say which client it is for.
SELECT redirect_uris FROM clients
WHERE tenant_id = @tenant_id AND kind = 'oidc' AND NOT disabled AND 'authorization_code' = ANY(grants) AND cardinality(redirect_uris) > 0;

-- name: HasPublicCodeClients :one
SELECT EXISTS (
    SELECT 1 FROM clients WHERE tenant_id = @tenant_id AND kind = 'oidc' AND public AND NOT disabled AND 'authorization_code' = ANY(grants)
);
