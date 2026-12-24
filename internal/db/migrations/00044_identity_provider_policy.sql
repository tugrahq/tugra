-- +goose Up
-- Per provider: the roles that a user gets when a sign-in with the provider
-- creates it, and the email domains that may sign in. Expand only: columns with
-- a default, which the previous release does not read.
ALTER TABLE identity_providers
    ADD COLUMN default_roles text[] NOT NULL DEFAULT '{}'::text[]
        CHECK (cardinality(default_roles) <= 20),
    ADD COLUMN allowed_domains text[] NOT NULL DEFAULT '{}'::text[]
        CHECK (cardinality(allowed_domains) <= 50);

-- +goose Down
ALTER TABLE identity_providers DROP COLUMN allowed_domains, DROP COLUMN default_roles;
