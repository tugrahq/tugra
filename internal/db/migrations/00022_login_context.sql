-- +goose Up
-- What an application said about a sign-in that it made itself, at the
-- login_url of a client. It is a small JSON object, and only kept: nothing
-- reads it into a token.
ALTER TABLE sso_sessions ADD COLUMN login_context jsonb;

-- +goose Down
ALTER TABLE sso_sessions DROP COLUMN login_context;
