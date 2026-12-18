-- +goose Up
-- Scopes granted to a client session of the browser flow, for the scope claim
-- of the tokens it gets. Sessions of the direct API and of earlier releases keep
-- the empty list.
ALTER TABLE sessions ADD COLUMN scopes text[] NOT NULL DEFAULT '{}';

-- The client session that the first use of a code started, so that a second use
-- of the code can end it. It stays empty for a code that was never used, and for
-- a use that failed before a session was started.
ALTER TABLE authorization_codes ADD COLUMN session_id uuid;

-- +goose Down
ALTER TABLE authorization_codes DROP COLUMN session_id;
ALTER TABLE sessions DROP COLUMN scopes;
