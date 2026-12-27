-- +goose Up
-- The languages of the built-in pages and the emails (issue #336). The default
-- of a tenant is used when a browser asks for no language that there is. The
-- locale of a user is the language of the last sign-in in a browser and is used
-- for emails and text messages; empty means the default of the tenant. Both have
-- a default, so that the previous release can still insert rows.
ALTER TABLE tenants ADD COLUMN default_locale text NOT NULL DEFAULT 'en' CHECK (default_locale ~ '^[a-z]{2,3}$');
ALTER TABLE users ADD COLUMN locale text NOT NULL DEFAULT '' CHECK (locale ~ '^([a-z]{2,3})?$');

-- +goose Down
ALTER TABLE users DROP COLUMN locale;
ALTER TABLE tenants DROP COLUMN default_locale;
