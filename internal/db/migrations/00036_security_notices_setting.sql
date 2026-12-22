-- +goose Up
-- Whether the users of the tenant get an email when something important about
-- their account changes. On, so that a tenant that never sets it is protected.
-- A replica of the previous release ignores the column.
ALTER TABLE tenants
    ADD COLUMN security_notices text NOT NULL DEFAULT 'on'
        CHECK (security_notices IN ('on', 'off'));

-- +goose Down
ALTER TABLE tenants DROP COLUMN security_notices;
