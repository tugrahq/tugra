-- name: GetSMTPSettings :one
SELECT host, port, security, username, password, from_address, from_name, allowed_sender_domains, trusted, config_locked
FROM smtp_settings WHERE tenant_id = $1;

-- name: LockSMTPSettings :one
-- Like GetSMTPSettings, and holds the row until the change is written.
SELECT host, port, security, username, password, from_address, from_name, allowed_sender_domains, trusted, config_locked
FROM smtp_settings WHERE tenant_id = $1 FOR UPDATE;

-- name: SetSMTPSettings :exec
INSERT INTO smtp_settings (tenant_id, host, port, security, username, password, from_address, from_name, allowed_sender_domains, trusted, config_locked)
VALUES (@tenant_id, @host, @port, @security, @username, @password, @from_address, @from_name, @allowed_sender_domains, @trusted, @config_locked)
ON CONFLICT (tenant_id) DO UPDATE SET host = excluded.host, port = excluded.port, security = excluded.security,
    username = excluded.username, password = excluded.password, from_address = excluded.from_address,
    from_name = excluded.from_name, allowed_sender_domains = excluded.allowed_sender_domains,
    trusted = excluded.trusted, config_locked = excluded.config_locked;

-- name: DeleteSMTPSettings :execrows
DELETE FROM smtp_settings WHERE tenant_id = $1;

-- name: LockedSMTPSettings :many
-- Across all tenants: what the configuration file defined last time.
SELECT tenant_id FROM smtp_settings WHERE config_locked ORDER BY tenant_id;

-- name: UnlockSMTPSettings :exec
UPDATE smtp_settings SET config_locked = false WHERE tenant_id = $1;

-- name: SMTPPasswordsToReencrypt :many
-- Maintenance across all tenants: the passwords that do not begin like a value
-- of the current encryption key.
SELECT tenant_id, password FROM smtp_settings
WHERE password <> ''::bytea AND substring(password FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea
ORDER BY tenant_id;

-- name: CountSMTPPasswordsToReencrypt :one
-- Across all tenants.
SELECT count(*) FROM smtp_settings
WHERE password <> ''::bytea AND substring(password FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea;

-- name: CountSMTPPasswordsUnderUnknownKey :one
-- Across all tenants: the values that begin like a value of none of the
-- configured encryption keys. Nothing can read them.
SELECT count(*) FROM smtp_settings
WHERE password <> ''::bytea AND NOT EXISTS (
    SELECT 1 FROM unnest(@known_prefixes::bytea[]) AS known
    WHERE substring(password FROM 1 FOR octet_length(known)) = known
);

-- name: ReencryptSMTPPassword :execrows
-- Writes only over the value that was read, so that replicas do not get in each
-- other's way.
UPDATE smtp_settings SET password = @password WHERE tenant_id = @tenant_id AND password = @previous;
