-- +goose Up
-- How the user signed in to the browser, as the amr claim of RFC 8176 names the
-- methods. The sessions of the clients that start from it repeat it. Sessions
-- of the previous release signed in with a password.
ALTER TABLE sso_sessions ADD COLUMN amr text[] NOT NULL DEFAULT '{pwd}';

-- +goose Down
ALTER TABLE sso_sessions DROP COLUMN amr;
