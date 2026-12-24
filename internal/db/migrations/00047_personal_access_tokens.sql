-- +goose Up
-- Personal access tokens: long-lived keys that a user makes for scripts and
-- tools. Only the SHA-256 of the secret is stored. The id is part of the token
-- and is looked up by the primary key. A replica of the previous release
-- ignores the table and the columns, and the feature is off by default.
CREATE TABLE personal_access_tokens (
    id           text PRIMARY KEY CHECK (id ~ '^[a-z2-7]{16}$'),
    tenant_id    text NOT NULL,
    user_id      uuid NOT NULL,
    name         text NOT NULL CHECK (name <> '' AND char_length(name) <= 100),
    secret_hash  bytea NOT NULL CHECK (octet_length(secret_hash) = 32),
    -- OpenID Connect scopes for UserInfo and permission names. The token holds
    -- the scopes that the user held when it was made, but what it may do is
    -- read from the user's roles at each call.
    scopes       text[] NOT NULL CHECK (cardinality(scopes) BETWEEN 1 AND 100),
    expires_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    last_used_ip inet,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX personal_access_tokens_user ON personal_access_tokens (tenant_id, user_id, created_at);

ALTER TABLE tenants
    ADD COLUMN personal_access_tokens text NOT NULL DEFAULT 'off'
        CHECK (personal_access_tokens IN ('on', 'off')),
    -- The longest lifetime of a token in days; 0 means no maximum, so that a
    -- token without an expiry is allowed.
    ADD COLUMN personal_access_token_max_days integer NOT NULL DEFAULT 365
        CHECK (personal_access_token_max_days BETWEEN 0 AND 3650),
    ADD COLUMN personal_access_token_password_change text NOT NULL DEFAULT 'revoke'
        CHECK (personal_access_token_password_change IN ('revoke', 'keep'));

-- +goose Down
ALTER TABLE tenants
    DROP COLUMN personal_access_token_password_change,
    DROP COLUMN personal_access_token_max_days,
    DROP COLUMN personal_access_tokens;
DROP TABLE personal_access_tokens;
