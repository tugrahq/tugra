-- +goose Up
-- A sign-in creates a session. Refresh tokens will belong to it.
CREATE TABLE sessions (
    tenant_id  text NOT NULL,
    id         uuid NOT NULL DEFAULT gen_random_uuid(),
    user_id    uuid NOT NULL,
    client_id  text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    ended_at   timestamptz,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX sessions_open_by_user ON sessions (tenant_id, user_id) WHERE ended_at IS NULL;

-- +goose Down
DROP TABLE sessions;
