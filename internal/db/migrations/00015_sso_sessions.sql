-- +goose Up
-- One row per sign-in in a browser. The cookie holds a random token, and only
-- its hash is stored. Client sessions started from the sign-in link to the row,
-- so that ending it ends them. A session of the direct API has no such row.
CREATE TABLE sso_sessions (
    tenant_id    text NOT NULL,
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL,
    token_hash   bytea NOT NULL,
    auth_time    timestamptz NOT NULL DEFAULT now(),
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz NOT NULL DEFAULT now(),
    ended_at     timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, token_hash),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX sso_sessions_open_by_user ON sso_sessions (tenant_id, user_id) WHERE ended_at IS NULL;

-- auth_time is when the user signed in, as the client sees it. Both columns
-- stay empty for the sessions of the direct API and of earlier releases.
ALTER TABLE sessions
    ADD COLUMN sso_session_id uuid,
    ADD COLUMN auth_time timestamptz,
    ADD FOREIGN KEY (tenant_id, sso_session_id) REFERENCES sso_sessions (tenant_id, id) ON DELETE SET NULL (sso_session_id);

CREATE INDEX sessions_by_sso ON sessions (tenant_id, sso_session_id) WHERE sso_session_id IS NOT NULL;

-- Lifetimes of the single sign-on session: how long it stays valid without use
-- and how long after sign-in at most.
ALTER TABLE tenants
    ADD COLUMN sso_idle_seconds integer NOT NULL DEFAULT 28800  -- 8 hours
        CHECK (sso_idle_seconds >= 60),
    ADD COLUMN sso_max_seconds integer NOT NULL DEFAULT 86400   -- 24 hours
        CHECK (sso_max_seconds <= 31536000),
    ADD CONSTRAINT tenants_sso_max_not_below_idle CHECK (sso_max_seconds >= sso_idle_seconds);

-- +goose Down
ALTER TABLE tenants
    DROP CONSTRAINT tenants_sso_max_not_below_idle,
    DROP COLUMN sso_max_seconds,
    DROP COLUMN sso_idle_seconds;
DROP INDEX sessions_by_sso;
ALTER TABLE sessions
    DROP COLUMN auth_time,
    DROP COLUMN sso_session_id;
DROP TABLE sso_sessions;
