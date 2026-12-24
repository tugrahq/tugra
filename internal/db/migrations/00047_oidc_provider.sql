-- +goose Up
-- Generic OpenID Connect providers. The key of a provider (provider) is the
-- fixed google or apple, or the slug of a generic one. Expand only: checks
-- are loosened, columns are added with defaults, and the previous release
-- neither reads them nor lists a generic provider on the sign-in page (its
-- query names google and apple).
ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_provider_check;
ALTER TABLE identity_providers ADD CONSTRAINT identity_providers_provider_check CHECK (
    provider IN ('google', 'apple')
    OR (provider ~ '^[a-z][a-z0-9-]{1,30}[a-z0-9]$' AND provider !~ '--' AND provider NOT IN ('oidc', 'social', 'callback', 'test')));

-- The type follows from the key, so that no write can make them differ.
ALTER TABLE identity_providers ADD COLUMN type text GENERATED ALWAYS AS (
    CASE WHEN provider IN ('google', 'apple') THEN provider ELSE 'oidc' END) STORED;

ALTER TABLE identity_providers
    ADD COLUMN issuer        text    NOT NULL DEFAULT '' CHECK (octet_length(issuer) <= 512),
    ADD COLUMN scopes        text[]  NOT NULL DEFAULT '{}'::text[] CHECK (cardinality(scopes) <= 10),
    ADD COLUMN button_label  text    NOT NULL DEFAULT '' CHECK (octet_length(button_label) <= 160),
    ADD COLUMN link_by_email boolean NOT NULL DEFAULT false,
    ADD COLUMN email_trust   text    NOT NULL DEFAULT 'claim' CHECK (email_trust IN ('claim', 'allowed_domains')),
    ADD CONSTRAINT identity_providers_oidc_issuer CHECK (provider IN ('google', 'apple') OR issuer <> '');

-- The issuer of the provider when the identity was linked: empty for google
-- and apple. A sign-in at a provider whose issuer is another one is refused.
ALTER TABLE user_identities DROP CONSTRAINT user_identities_provider_check;
ALTER TABLE user_identities ADD CONSTRAINT user_identities_provider_check CHECK (
    provider IN ('google', 'apple')
    OR (provider ~ '^[a-z][a-z0-9-]{1,30}[a-z0-9]$' AND provider !~ '--' AND provider NOT IN ('oidc', 'social', 'callback', 'test')));
ALTER TABLE user_identities ADD COLUMN issuer text NOT NULL DEFAULT '' CHECK (octet_length(issuer) <= 512);

-- +goose Down
ALTER TABLE user_identities DROP COLUMN issuer;
DELETE FROM user_identities WHERE provider NOT IN ('google', 'apple');
ALTER TABLE user_identities DROP CONSTRAINT user_identities_provider_check;
ALTER TABLE user_identities ADD CONSTRAINT user_identities_provider_check CHECK (provider IN ('google', 'apple'));
DELETE FROM identity_providers WHERE provider NOT IN ('google', 'apple');
ALTER TABLE identity_providers
    DROP CONSTRAINT identity_providers_oidc_issuer,
    DROP COLUMN email_trust, DROP COLUMN link_by_email, DROP COLUMN button_label, DROP COLUMN scopes, DROP COLUMN issuer,
    DROP COLUMN type;
ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_provider_check;
ALTER TABLE identity_providers ADD CONSTRAINT identity_providers_provider_check CHECK (provider IN ('google', 'apple'));
