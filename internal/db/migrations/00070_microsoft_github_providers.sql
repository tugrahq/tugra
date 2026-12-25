-- +goose Up
-- Microsoft and GitHub as fixed providers, beside google and apple. Their keys
-- are fixed words, so a generic provider can no longer be called microsoft or
-- github. Expand only: the checks are loosened, a column is added with a
-- default, and the previous release neither reads the column nor lists the new
-- providers on the sign-in page (its query names google, apple and the type oidc).
ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_provider_check;
ALTER TABLE identity_providers ADD CONSTRAINT identity_providers_provider_check CHECK (
    provider IN ('google', 'apple', 'microsoft', 'github')
    OR (provider ~ '^[a-z][a-z0-9-]{1,30}[a-z0-9]$' AND provider !~ '--' AND provider NOT IN ('oidc', 'social', 'callback', 'test')));

-- The type follows from the key, so that no write can make them differ.
ALTER TABLE identity_providers DROP COLUMN type;
ALTER TABLE identity_providers ADD COLUMN type text GENERATED ALWAYS AS (
    CASE WHEN provider IN ('google', 'apple', 'microsoft', 'github') THEN provider ELSE 'oidc' END) STORED;

ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_oidc_issuer;
ALTER TABLE identity_providers ADD CONSTRAINT identity_providers_oidc_issuer CHECK (
    provider IN ('google', 'apple', 'microsoft', 'github') OR issuer <> '');

-- The directory of Microsoft that may sign in: common, organizations,
-- consumers or the id of one directory. Empty for every other provider.
ALTER TABLE identity_providers
    ADD COLUMN microsoft_tenant text NOT NULL DEFAULT '' CHECK (octet_length(microsoft_tenant) <= 64);

ALTER TABLE user_identities DROP CONSTRAINT user_identities_provider_check;
ALTER TABLE user_identities ADD CONSTRAINT user_identities_provider_check CHECK (
    provider IN ('google', 'apple', 'microsoft', 'github')
    OR (provider ~ '^[a-z][a-z0-9-]{1,30}[a-z0-9]$' AND provider !~ '--' AND provider NOT IN ('oidc', 'social', 'callback', 'test')));

-- +goose Down
DELETE FROM user_identities WHERE provider IN ('microsoft', 'github');
ALTER TABLE user_identities DROP CONSTRAINT user_identities_provider_check;
ALTER TABLE user_identities ADD CONSTRAINT user_identities_provider_check CHECK (
    provider IN ('google', 'apple')
    OR (provider ~ '^[a-z][a-z0-9-]{1,30}[a-z0-9]$' AND provider !~ '--' AND provider NOT IN ('oidc', 'social', 'callback', 'test')));
ALTER TABLE identity_providers DROP COLUMN microsoft_tenant;
DELETE FROM identity_providers WHERE provider IN ('microsoft', 'github');
ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_oidc_issuer;
ALTER TABLE identity_providers ADD CONSTRAINT identity_providers_oidc_issuer CHECK (provider IN ('google', 'apple') OR issuer <> '');
ALTER TABLE identity_providers DROP COLUMN type;
ALTER TABLE identity_providers ADD COLUMN type text GENERATED ALWAYS AS (
    CASE WHEN provider IN ('google', 'apple') THEN provider ELSE 'oidc' END) STORED;
ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_provider_check;
ALTER TABLE identity_providers ADD CONSTRAINT identity_providers_provider_check CHECK (
    provider IN ('google', 'apple')
    OR (provider ~ '^[a-z][a-z0-9-]{1,30}[a-z0-9]$' AND provider !~ '--' AND provider NOT IN ('oidc', 'social', 'callback', 'test')));
