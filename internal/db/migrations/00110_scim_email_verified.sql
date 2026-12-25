-- +goose Up
-- Whether an email address that SCIM provisions counts as verified, because the
-- identity source of the tenant is authoritative for it. Off, so that the
-- address stays unverified until the user proves it. Expand only: a replica of
-- the previous release ignores the column.
ALTER TABLE tenants
    ADD COLUMN scim_email_verified text NOT NULL DEFAULT 'off'
        CHECK (scim_email_verified IN ('on', 'off'));

-- +goose Down
ALTER TABLE tenants DROP COLUMN scim_email_verified;
