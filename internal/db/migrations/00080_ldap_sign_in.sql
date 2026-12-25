-- +goose Up
-- LDAP and Active Directory sign-in. One server per tenant. The password of the
-- service account is encrypted with the encryption key, like the SMTP password.
-- Only a table is added, so the previous release runs on this schema and ignores it.
CREATE TABLE ldap_settings (
    tenant_id         text    PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    enabled           boolean NOT NULL DEFAULT false,
    url               text    NOT NULL CHECK (octet_length(url) BETWEEN 1 AND 512),
    ca_cert           text    NOT NULL DEFAULT '' CHECK (octet_length(ca_cert) <= 16384),
    bind_dn           text    NOT NULL CHECK (octet_length(bind_dn) BETWEEN 1 AND 1024),
    bind_password     bytea   NOT NULL,
    user_base         text    NOT NULL CHECK (octet_length(user_base) BETWEEN 1 AND 1024),
    user_filter       text    NOT NULL CHECK (octet_length(user_filter) BETWEEN 1 AND 1024),
    group_filter      text    NOT NULL DEFAULT '' CHECK (octet_length(group_filter) <= 1024),
    mail_attribute    text    NOT NULL DEFAULT 'mail' CHECK (octet_length(mail_attribute) BETWEEN 1 AND 64),
    name_attribute    text    NOT NULL DEFAULT 'displayName' CHECK (octet_length(name_attribute) BETWEEN 1 AND 64),
    subject_attribute text    NOT NULL DEFAULT 'entryUUID' CHECK (octet_length(subject_attribute) BETWEEN 1 AND 64),
    timeout_seconds   integer NOT NULL DEFAULT 5 CHECK (timeout_seconds BETWEEN 1 AND 30),
    max_connections   integer NOT NULL DEFAULT 5 CHECK (max_connections BETWEEN 1 AND 20),
    ldap_first        boolean NOT NULL DEFAULT false,
    allow_sign_up     boolean NOT NULL DEFAULT false,
    link_by_email     boolean NOT NULL DEFAULT false,
    default_roles     text[]  NOT NULL DEFAULT '{}'::text[] CHECK (cardinality(default_roles) <= 20),
    allowed_domains   text[]  NOT NULL DEFAULT '{}'::text[] CHECK (cardinality(allowed_domains) <= 50),
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);

-- ldap is the provider key of the identities that an LDAP sign-in links
-- (user_identities.provider), so no generic OpenID Connect provider may be
-- called that. NOT VALID: a provider that has the slug already stays as it is.
ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_provider_check;
ALTER TABLE identity_providers ADD CONSTRAINT identity_providers_provider_check CHECK (
    provider IN ('google', 'apple', 'microsoft', 'github')
    OR (provider ~ '^[a-z][a-z0-9-]{1,30}[a-z0-9]$' AND provider !~ '--' AND provider NOT IN ('oidc', 'social', 'callback', 'test', 'ldap'))) NOT VALID;

-- +goose Down
ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_provider_check;
ALTER TABLE identity_providers ADD CONSTRAINT identity_providers_provider_check CHECK (
    provider IN ('google', 'apple', 'microsoft', 'github')
    OR (provider ~ '^[a-z][a-z0-9-]{1,30}[a-z0-9]$' AND provider !~ '--' AND provider NOT IN ('oidc', 'social', 'callback', 'test')));
DROP TABLE ldap_settings;
