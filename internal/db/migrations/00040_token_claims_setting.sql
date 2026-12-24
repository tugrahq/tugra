-- +goose Up
-- Which authorization claims go into the tokens of the tenant: the roles and
-- the permissions (the default, as before), or the roles only. A replica of the
-- previous release ignores the column and keeps putting both in.
ALTER TABLE tenants
    ADD COLUMN token_claims text NOT NULL DEFAULT 'roles_and_permissions'
        CHECK (token_claims IN ('roles_and_permissions', 'roles_only'));

-- +goose Down
ALTER TABLE tenants DROP COLUMN token_claims;
