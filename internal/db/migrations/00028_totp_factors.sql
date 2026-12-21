-- +goose Up
-- The second factor of a user: one time-based one-time password secret,
-- encrypted. It counts once confirmed_at is set. last_used_step is the time step
-- of the last code that was accepted, so that no code works twice.
CREATE TABLE totp_factors (
    tenant_id      text NOT NULL,
    user_id        uuid NOT NULL,
    secret         bytea NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    confirmed_at   timestamptz,
    last_used_step bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, user_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

-- +goose Down
DROP TABLE totp_factors;
