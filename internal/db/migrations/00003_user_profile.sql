-- +goose Up
ALTER TABLE users
    ADD COLUMN name     text  NOT NULL DEFAULT '',
    ADD COLUMN metadata jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(metadata) = 'object'),
    -- A deleted user keeps only the row, so that its id is never used again.
    ADD CONSTRAINT users_deleted_holds_no_personal_data CHECK (
        state <> 'deleted' OR (email IS NULL AND username IS NULL AND password_hash IS NULL
                               AND name = '' AND metadata = '{}'));

-- +goose Down
ALTER TABLE users
    DROP CONSTRAINT users_deleted_holds_no_personal_data,
    DROP COLUMN metadata,
    DROP COLUMN name;
