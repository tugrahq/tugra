-- +goose Up
-- The keys of the user's metadata that go into tokens. A tenant that lists none
-- puts no metadata into tokens.
ALTER TABLE tenants ADD COLUMN token_metadata_claims text[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE tenants DROP COLUMN token_metadata_claims;
