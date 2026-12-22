-- +goose Up
-- One row per sign-in to the admin panel. The cookie holds a random token and
-- only its hash is stored. The panel has its own table: a session of the
-- clients (sessions) needs a client, and the system realm has no single
-- sign-on session. The realm is the tenant of the user, or system. The idle and
-- the longest lifetime are set by the binary, not stored per row.
CREATE TABLE panel_sessions (
    tenant_id    text NOT NULL,
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL,
    token_hash   bytea NOT NULL UNIQUE,
    amr          text[] NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz NOT NULL DEFAULT now(),
    ended_at     timestamptz,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX panel_sessions_open_by_user ON panel_sessions (tenant_id, user_id) WHERE ended_at IS NULL;
-- The maintenance task ends what ran out and deletes what ended long ago.
CREATE INDEX panel_sessions_open ON panel_sessions (last_used_at) WHERE ended_at IS NULL;
CREATE INDEX panel_sessions_ended ON panel_sessions (ended_at) WHERE ended_at IS NOT NULL;

-- +goose Down
DROP TABLE panel_sessions;
