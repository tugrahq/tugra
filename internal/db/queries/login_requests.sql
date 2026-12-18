-- name: AddLoginRequest :exec
INSERT INTO login_requests (tenant_id, id_hash, client_id, login_hint, data, expires_at)
VALUES (@tenant_id, @id_hash, @client_id, @login_hint, @data, now() + make_interval(secs => @ttl_seconds::float8));

-- name: GetLoginRequest :one
SELECT client_id, login_hint, data FROM login_requests
WHERE tenant_id = @tenant_id AND id_hash = @id_hash AND expires_at > now();

-- name: TakeLoginRequest :one
-- Deletes the request and returns it, in one statement, so that of any number
-- of concurrent requests with the same id exactly one gets a row.
DELETE FROM login_requests
WHERE tenant_id = @tenant_id AND id_hash = @id_hash AND expires_at > now()
RETURNING client_id, login_hint, data;

-- name: PurgeLoginRequests :execrows
-- Runs over all tenants.
DELETE FROM login_requests WHERE expires_at <= now();
