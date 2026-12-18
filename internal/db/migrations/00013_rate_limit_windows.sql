-- +goose Up
-- Counters of different purposes have different windows, so a counter keeps its
-- own. A row written by the previous release has the 15 minutes it always used.
ALTER TABLE rate_limits ADD COLUMN window_seconds integer NOT NULL DEFAULT 900 CHECK (window_seconds > 0);

-- +goose Down
ALTER TABLE rate_limits DROP COLUMN window_seconds;
