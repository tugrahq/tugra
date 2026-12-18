-- +goose Up
-- Settings for OpenID Connect. A client of the previous release has none of
-- them, which is what the defaults say. login_client names a confidential
-- client of the same tenant; the application checks that, because the client
-- may change later.
ALTER TABLE clients
    ADD COLUMN redirect_uris             text[] NOT NULL DEFAULT '{}',
    ADD COLUMN post_logout_redirect_uris text[] NOT NULL DEFAULT '{}',
    ADD COLUMN scopes                    text[] NOT NULL DEFAULT '{}',
    ADD COLUMN login_url                 text   NOT NULL DEFAULT '',
    ADD COLUMN login_client              text   NOT NULL DEFAULT '',
    ADD CONSTRAINT clients_login_check CHECK ((login_url = '') = (login_client = ''));

-- +goose Down
ALTER TABLE clients
    DROP CONSTRAINT clients_login_check,
    DROP COLUMN login_client,
    DROP COLUMN login_url,
    DROP COLUMN scopes,
    DROP COLUMN post_logout_redirect_uris,
    DROP COLUMN redirect_uris;
