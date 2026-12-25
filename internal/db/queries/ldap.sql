-- name: GetLDAPSettings :one
SELECT enabled, url, ca_cert, bind_dn, bind_password, user_base, user_filter, group_filter, mail_attribute, name_attribute, subject_attribute, timeout_seconds, max_connections, ldap_first, allow_sign_up, link_by_email, default_roles, allowed_domains
FROM ldap_settings WHERE tenant_id = @tenant_id;

-- name: LockLDAPSettings :one
-- Like GetLDAPSettings, and holds the row until the change is written.
SELECT enabled, url, ca_cert, bind_dn, bind_password, user_base, user_filter, group_filter, mail_attribute, name_attribute, subject_attribute, timeout_seconds, max_connections, ldap_first, allow_sign_up, link_by_email, default_roles, allowed_domains
FROM ldap_settings WHERE tenant_id = @tenant_id FOR UPDATE;

-- name: SetLDAPSettings :exec
INSERT INTO ldap_settings (tenant_id, enabled, url, ca_cert, bind_dn, bind_password, user_base, user_filter, group_filter, mail_attribute, name_attribute, subject_attribute, timeout_seconds, max_connections, ldap_first, allow_sign_up, link_by_email, default_roles, allowed_domains)
VALUES (@tenant_id, @enabled, @url, @ca_cert, @bind_dn, @bind_password, @user_base, @user_filter, @group_filter, @mail_attribute, @name_attribute, @subject_attribute, @timeout_seconds, @max_connections, @ldap_first, @allow_sign_up, @link_by_email, @default_roles::text[], @allowed_domains::text[])
ON CONFLICT (tenant_id) DO UPDATE SET enabled = excluded.enabled, url = excluded.url, ca_cert = excluded.ca_cert,
    bind_dn = excluded.bind_dn, bind_password = excluded.bind_password, user_base = excluded.user_base,
    user_filter = excluded.user_filter, group_filter = excluded.group_filter, mail_attribute = excluded.mail_attribute,
    name_attribute = excluded.name_attribute, subject_attribute = excluded.subject_attribute,
    timeout_seconds = excluded.timeout_seconds, max_connections = excluded.max_connections,
    ldap_first = excluded.ldap_first, allow_sign_up = excluded.allow_sign_up, link_by_email = excluded.link_by_email,
    default_roles = excluded.default_roles, allowed_domains = excluded.allowed_domains, updated_at = now();

-- name: DeleteLDAPSettings :execrows
DELETE FROM ldap_settings WHERE tenant_id = @tenant_id;

-- name: LDAPPasswordsToReencrypt :many
-- Maintenance across all tenants: the passwords that do not begin like a value
-- of the current encryption key.
SELECT tenant_id, bind_password FROM ldap_settings
WHERE bind_password <> ''::bytea AND substring(bind_password FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea
ORDER BY tenant_id;

-- name: CountLDAPPasswordsToReencrypt :one
-- Across all tenants.
SELECT count(*) FROM ldap_settings
WHERE bind_password <> ''::bytea AND substring(bind_password FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea;

-- name: CountLDAPPasswordsUnderUnknownKey :one
-- Across all tenants: the values that begin like a value of none of the
-- configured encryption keys. Nothing can read them.
SELECT count(*) FROM ldap_settings
WHERE bind_password <> ''::bytea AND NOT EXISTS (
    SELECT 1 FROM unnest(@known_prefixes::bytea[]) AS known
    WHERE substring(bind_password FROM 1 FOR octet_length(known)) = known
);

-- name: ReencryptLDAPPassword :execrows
-- Writes only over the value that was read, so that replicas do not get in each
-- other's way.
UPDATE ldap_settings SET bind_password = @password WHERE tenant_id = @tenant_id AND bind_password = @previous;
