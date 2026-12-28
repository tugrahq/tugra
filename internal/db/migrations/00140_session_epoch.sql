-- +goose Up
-- A sign-in opens its session only if nothing has ended the sessions of the
-- user since the sign-in read the user (#415). The column counts those ends. It
-- has a default, so that the previous release can still insert rows.
ALTER TABLE users ADD COLUMN session_epoch bigint NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE users DROP COLUMN session_epoch;
