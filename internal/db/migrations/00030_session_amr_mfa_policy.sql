-- +goose Up
-- How the user signed in, as the amr claim of RFC 8176 names it. A refresh
-- repeats it. Sessions of the previous release signed in with a password.
ALTER TABLE sessions ADD COLUMN amr text[] NOT NULL DEFAULT '{pwd}';

-- Whether a second factor is off, optional or required for the users of the
-- tenant. Off until the management API can set it.
ALTER TABLE tenants
    ADD COLUMN mfa_policy text NOT NULL DEFAULT 'off'
        CHECK (mfa_policy IN ('off', 'optional', 'required'));

-- +goose Down
ALTER TABLE tenants DROP COLUMN mfa_policy;
ALTER TABLE sessions DROP COLUMN amr;
