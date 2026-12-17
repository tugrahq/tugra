-- +goose Up
ALTER TABLE tenants
    ADD COLUMN refresh_idle_seconds integer NOT NULL DEFAULT 1209600  -- 14 days
        CHECK (refresh_idle_seconds >= 60),
    ADD COLUMN refresh_max_seconds integer NOT NULL DEFAULT 7776000   -- 90 days
        CHECK (refresh_max_seconds <= 31536000),
    ADD CONSTRAINT tenants_refresh_max_not_below_idle CHECK (refresh_max_seconds >= refresh_idle_seconds);

-- Every use of a refresh token adds a row. Only the hash is stored. A token
-- that was used keeps, for a few seconds, its successor encrypted, so that a
-- repeated request gets the same answer.
CREATE TABLE refresh_tokens (
    tenant_id        text NOT NULL,
    hash             bytea NOT NULL,
    session_id       uuid NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    used_at          timestamptz,
    successor_sealed bytea,
    PRIMARY KEY (tenant_id, hash),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions (tenant_id, id) ON DELETE CASCADE,
    CHECK (successor_sealed IS NULL OR used_at IS NOT NULL)
);

CREATE INDEX refresh_tokens_created ON refresh_tokens (created_at);
CREATE INDEX refresh_tokens_sealed ON refresh_tokens (used_at) WHERE successor_sealed IS NOT NULL;

-- +goose Down
DROP TABLE refresh_tokens;
ALTER TABLE tenants
    DROP CONSTRAINT tenants_refresh_max_not_below_idle,
    DROP COLUMN refresh_max_seconds,
    DROP COLUMN refresh_idle_seconds;
