-- +goose Up
-- Whether the built-in account page of the tenant (password, sessions, second
-- factor) is served. On, so that users have a page without application code. A
-- replica of the previous release ignores the column.
ALTER TABLE tenants
    ADD COLUMN account_page text NOT NULL DEFAULT 'on'
        CHECK (account_page IN ('on', 'off'));

-- +goose Down
ALTER TABLE tenants DROP COLUMN account_page;
