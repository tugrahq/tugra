-- +goose Up
-- Sign in with Google and Apple. Only tables and nullable columns are added, so
-- the previous release runs on this schema: it does not know the tables, and an
-- active user without a password hash, which a social sign-in creates, cannot
-- use a password there.

-- Which providers a tenant offers, and the credentials of its application at
-- the provider. client_secret (Google) and apple_key (the .p8 key of Apple) are
-- encrypted with the encryption key, empty if there is none.
CREATE TABLE identity_providers (
    tenant_id     text    NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    provider      text    NOT NULL CHECK (provider IN ('google', 'apple')),
    enabled       boolean NOT NULL DEFAULT false,
    client_id     text    NOT NULL CHECK (octet_length(client_id) <= 255),
    client_secret bytea   NOT NULL DEFAULT ''::bytea,
    apple_team_id text    NOT NULL DEFAULT '' CHECK (octet_length(apple_team_id) <= 64),
    apple_key_id  text    NOT NULL DEFAULT '' CHECK (octet_length(apple_key_id) <= 64),
    apple_key     bytea   NOT NULL DEFAULT ''::bytea,
    allow_sign_up boolean NOT NULL DEFAULT false,
    -- Defined by the configuration file, so the API cannot change it.
    config_locked boolean NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, provider),
    CHECK (provider <> 'apple' OR (apple_team_id <> '' AND apple_key_id <> ''))
);

-- A person's account at a provider, linked to a user. subject is the "sub" of
-- the provider. email is what the provider gave at the last sign-in, for
-- information only; it never decides who signs in.
CREATE TABLE user_identities (
    tenant_id       text NOT NULL,
    id              uuid NOT NULL DEFAULT gen_random_uuid(),
    user_id         uuid NOT NULL,
    provider        text NOT NULL CHECK (provider IN ('google', 'apple')),
    subject         text NOT NULL CHECK (subject <> '' AND octet_length(subject) <= 255),
    email           text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_sign_in_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, provider, subject),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX user_identities_user ON user_identities (tenant_id, user_id);

-- Which provider signed a session in, so that a refresh repeats the claim idp.
-- Null for a sign-in with a password.
ALTER TABLE sessions     ADD COLUMN idp text;
ALTER TABLE sso_sessions ADD COLUMN idp text;

-- +goose Down
ALTER TABLE sso_sessions DROP COLUMN idp;
ALTER TABLE sessions DROP COLUMN idp;
DROP TABLE user_identities;
DROP TABLE identity_providers;
