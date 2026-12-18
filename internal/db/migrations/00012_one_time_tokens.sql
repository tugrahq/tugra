-- +goose Up
-- Single-use tokens for flows such as email verification, password reset and
-- invitations. Only a hash of the token is stored. The subject is the id of
-- what the token is about, for example a user. The data is optional and bound
-- to the token, so a consumer does not have to trust the request for it.
CREATE TABLE one_time_tokens (
    tenant_id   text NOT NULL REFERENCES tenants (id),
    hash        bytea NOT NULL,
    purpose     text NOT NULL CHECK (purpose <> ''),
    subject     text NOT NULL,
    data        bytea,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    consumed_at timestamptz,
    PRIMARY KEY (tenant_id, hash)
);

CREATE INDEX one_time_tokens_subject ON one_time_tokens (tenant_id, subject, purpose);
CREATE INDEX one_time_tokens_expires ON one_time_tokens (expires_at);

-- +goose Down
DROP TABLE one_time_tokens;
