-- +goose Up
-- The list of a user's sessions reads the newest refresh token of each one, and
-- deleting a session deletes its tokens.
CREATE INDEX refresh_tokens_by_session ON refresh_tokens (tenant_id, session_id, created_at);

-- +goose Down
DROP INDEX refresh_tokens_by_session;
