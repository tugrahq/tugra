-- +goose Up
-- Authorization codes of the browser flow. The code is random and only its hash
-- is stored. It is used by one token request: consumed_at is set then and the
-- row stays, so that a second use is told apart from a code that never existed
-- (the application then ends what the first use started). The maintenance task
-- deletes rows a day after they expired.
CREATE TABLE authorization_codes (
    tenant_id      text NOT NULL,
    hash           bytea NOT NULL,
    client_id      text NOT NULL,
    user_id        uuid NOT NULL,
    sso_session_id uuid NOT NULL,
    redirect_uri   text NOT NULL,
    scopes         text[] NOT NULL,
    nonce          text NOT NULL DEFAULT '',
    code_challenge text NOT NULL DEFAULT '',
    auth_time      timestamptz NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    consumed_at    timestamptz,
    PRIMARY KEY (tenant_id, hash),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, sso_session_id) REFERENCES sso_sessions (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX authorization_codes_expires ON authorization_codes (expires_at);

-- +goose Down
DROP TABLE authorization_codes;
