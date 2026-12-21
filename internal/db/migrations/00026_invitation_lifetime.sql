-- +goose Up
-- How long the link of an invitation works. 7 days unless the tenant sets it.
ALTER TABLE tenants
    ADD COLUMN invitation_ttl_seconds integer NOT NULL DEFAULT 604800
        CHECK (invitation_ttl_seconds BETWEEN 300 AND 2592000);

-- +goose Down
ALTER TABLE tenants DROP COLUMN invitation_ttl_seconds;
