-- +goose Up
-- Native sign-in with Google and Apple: the ID token that an app got from the
-- provider SDK is checked against these audiences besides client_id. Expand
-- only: a column with a default, which the previous release does not read.
ALTER TABLE identity_providers
    ADD COLUMN additional_client_ids text[] NOT NULL DEFAULT '{}'::text[]
        CHECK (cardinality(additional_client_ids) <= 10);

-- +goose Down
ALTER TABLE identity_providers DROP COLUMN additional_client_ids;
