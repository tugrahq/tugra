-- name: GetIdentityProvider :one
SELECT provider, enabled, client_id, client_secret, apple_team_id, apple_key_id, apple_key, allow_sign_up, config_locked, additional_client_ids, default_roles, allowed_domains, issuer, scopes, button_label, link_by_email, email_trust, saml, saml_metadata_url, saml_sso_url, saml_certs, saml_valid_until, saml_fetched_at, saml_email_attr, saml_name_attr, saml_subject_attr, microsoft_tenant
FROM identity_providers WHERE tenant_id = @tenant_id AND provider = @provider;

-- name: LockIdentityProvider :one
-- Like GetIdentityProvider, and holds the row until the change is written.
SELECT provider, enabled, client_id, client_secret, apple_team_id, apple_key_id, apple_key, allow_sign_up, config_locked, additional_client_ids, default_roles, allowed_domains, issuer, scopes, button_label, link_by_email, email_trust, saml, saml_metadata_url, saml_sso_url, saml_certs, saml_valid_until, saml_fetched_at, saml_email_attr, saml_name_attr, saml_subject_attr, microsoft_tenant
FROM identity_providers WHERE tenant_id = @tenant_id AND provider = @provider FOR UPDATE;

-- name: ListIdentityProviders :many
SELECT provider, enabled, client_id, client_secret, apple_team_id, apple_key_id, apple_key, allow_sign_up, config_locked, additional_client_ids, default_roles, allowed_domains, issuer, scopes, button_label, link_by_email, email_trust, saml, saml_metadata_url, saml_sso_url, saml_certs, saml_valid_until, saml_fetched_at, saml_email_attr, saml_name_attr, saml_subject_attr, microsoft_tenant
FROM identity_providers WHERE tenant_id = @tenant_id ORDER BY provider;

-- name: EnabledIdentityProviders :many
-- The providers that the tenant offers: enabled and complete, so that the
-- sign-in page never shows a button that cannot work.
SELECT provider, button_label, saml FROM identity_providers
WHERE tenant_id = @tenant_id AND enabled AND client_id <> ''
  AND ((provider = 'google' AND client_secret <> ''::bytea)
    OR (provider = 'apple' AND apple_key <> ''::bytea)
    OR (provider = 'github' AND client_secret <> ''::bytea)
    OR (provider = 'microsoft' AND client_secret <> ''::bytea AND microsoft_tenant <> '')
    OR (type = 'oidc' AND NOT saml AND client_secret <> ''::bytea AND issuer <> '')
    OR (saml AND saml_sso_url <> '' AND cardinality(saml_certs) > 0))
ORDER BY provider;

-- name: SetIdentityProvider :exec
INSERT INTO identity_providers (tenant_id, provider, enabled, client_id, client_secret, apple_team_id, apple_key_id, apple_key, allow_sign_up, config_locked, additional_client_ids, default_roles, allowed_domains, issuer, scopes, button_label, link_by_email, email_trust, saml, saml_metadata_url, saml_sso_url, saml_certs, saml_valid_until, saml_fetched_at, saml_email_attr, saml_name_attr, saml_subject_attr, microsoft_tenant)
VALUES (@tenant_id, @provider, @enabled, @client_id, @client_secret, @apple_team_id, @apple_key_id, @apple_key, @allow_sign_up, @config_locked, @additional_client_ids::text[], @default_roles::text[], @allowed_domains::text[], @issuer, @scopes::text[], @button_label, @link_by_email, @email_trust, @saml, @saml_metadata_url, @saml_sso_url, @saml_certs::text[], @saml_valid_until, @saml_fetched_at, @saml_email_attr, @saml_name_attr, @saml_subject_attr, @microsoft_tenant)
ON CONFLICT (tenant_id, provider) DO UPDATE SET enabled = excluded.enabled, client_id = excluded.client_id,
    client_secret = excluded.client_secret, apple_team_id = excluded.apple_team_id, apple_key_id = excluded.apple_key_id,
    apple_key = excluded.apple_key, allow_sign_up = excluded.allow_sign_up, config_locked = excluded.config_locked, additional_client_ids = excluded.additional_client_ids,
    default_roles = excluded.default_roles, allowed_domains = excluded.allowed_domains,
    issuer = excluded.issuer, scopes = excluded.scopes, button_label = excluded.button_label,
    link_by_email = excluded.link_by_email, email_trust = excluded.email_trust,
    saml = excluded.saml, saml_metadata_url = excluded.saml_metadata_url, saml_sso_url = excluded.saml_sso_url,
    saml_certs = excluded.saml_certs, saml_valid_until = excluded.saml_valid_until, saml_fetched_at = excluded.saml_fetched_at,
    saml_email_attr = excluded.saml_email_attr, saml_name_attr = excluded.saml_name_attr, saml_subject_attr = excluded.saml_subject_attr, microsoft_tenant = excluded.microsoft_tenant,
    updated_at = now();

-- name: DeleteIdentityProvider :execrows
DELETE FROM identity_providers WHERE tenant_id = @tenant_id AND provider = @provider;

-- name: LockedIdentityProviders :many
-- Across all tenants: what the configuration file defined last time.
SELECT tenant_id, provider FROM identity_providers WHERE config_locked ORDER BY tenant_id, provider;

-- name: UnlockIdentityProvider :exec
UPDATE identity_providers SET config_locked = false, updated_at = now() WHERE tenant_id = @tenant_id AND provider = @provider;

-- name: IdentityProviderSecretsToReencrypt :many
-- Maintenance across all tenants: the rows with a secret that does not begin
-- like a value of the current encryption key.
SELECT tenant_id, provider, client_secret, apple_key FROM identity_providers
WHERE (client_secret <> ''::bytea AND substring(client_secret FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea)
   OR (apple_key <> ''::bytea AND substring(apple_key FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea)
ORDER BY tenant_id, provider LIMIT 500;

-- name: CountIdentityProviderSecretsToReencrypt :one
-- Across all tenants, one for each secret.
SELECT (count(*) FILTER (WHERE client_secret <> ''::bytea AND substring(client_secret FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea)
      + count(*) FILTER (WHERE apple_key <> ''::bytea AND substring(apple_key FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea))::bigint
FROM identity_providers;

-- name: CountIdentityProviderSecretsUnderUnknownKey :one
-- Across all tenants: the values that begin like a value of none of the
-- configured encryption keys. Nothing can read them.
SELECT (count(*) FILTER (WHERE client_secret <> ''::bytea AND NOT EXISTS (
            SELECT 1 FROM unnest(@known_prefixes::bytea[]) AS known
            WHERE substring(client_secret FROM 1 FOR octet_length(known)) = known))
      + count(*) FILTER (WHERE apple_key <> ''::bytea AND NOT EXISTS (
            SELECT 1 FROM unnest(@known_prefixes::bytea[]) AS known
            WHERE substring(apple_key FROM 1 FOR octet_length(known)) = known)))::bigint
FROM identity_providers;

-- name: ReencryptIdentityProviderSecrets :execrows
-- Writes only over the values that were read, so that replicas do not get in
-- each other's way.
UPDATE identity_providers SET client_secret = @client_secret, apple_key = @apple_key
WHERE tenant_id = @tenant_id AND provider = @provider
  AND client_secret = @previous_client_secret AND apple_key = @previous_apple_key;

-- name: CountGenericIdentityProviders :one
SELECT count(*) FROM identity_providers WHERE tenant_id = @tenant_id AND type = 'oidc' AND NOT saml;

-- name: CountProviderIdentities :one
-- The identities that people have linked at one provider of the tenant.
SELECT count(*) FROM user_identities WHERE tenant_id = @tenant_id AND provider = @provider;

-- name: CountSAMLIdentityProviders :one
SELECT count(*) FROM identity_providers WHERE tenant_id = @tenant_id AND saml;

-- name: SetSAMLMetadata :execrows
-- Stores metadata that was fetched again. It writes only if the entity id is
-- the one that is stored: an identity belongs to the issuer that vouched for it.
UPDATE identity_providers SET saml_sso_url = @saml_sso_url, saml_certs = @saml_certs::text[],
    saml_valid_until = @saml_valid_until, saml_fetched_at = @saml_fetched_at, updated_at = now()
WHERE tenant_id = @tenant_id AND provider = @provider AND saml AND issuer = @issuer;

-- name: RecordSAMLAssertion :execrows
-- Returns 0 for an assertion that was used before.
INSERT INTO saml_assertions (tenant_id, provider, assertion_hash, expires_at)
VALUES (@tenant_id, @provider, @assertion_hash, @expires_at)
ON CONFLICT DO NOTHING;

-- name: PurgeSAMLAssertions :execrows
-- Runs over all tenants.
DELETE FROM saml_assertions WHERE expires_at <= now();
