-- +goose Up
-- When a used code was first presented again. The first use reads it when it
-- records its session, so a reuse that came before that is not lost.
ALTER TABLE authorization_codes ADD COLUMN reused_at timestamptz;

-- +goose Down
ALTER TABLE authorization_codes DROP COLUMN reused_at;
