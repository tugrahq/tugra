-- +goose Up
-- What the built-in pages of a tenant show: a title and a logo, which is a data
-- URI of a PNG or JPEG image. Empty means none.
ALTER TABLE tenants
    ADD COLUMN page_title text NOT NULL DEFAULT '' CHECK (char_length(page_title) <= 100),
    ADD COLUMN logo text NOT NULL DEFAULT '' CHECK (octet_length(logo) <= 44000);

-- +goose Down
ALTER TABLE tenants DROP COLUMN page_title, DROP COLUMN logo;
