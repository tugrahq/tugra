-- +goose Up
-- The second proof for the first second factor of a user under the required
-- policy: one code per user, sent by email or issued by an administrator. Only
-- a keyed hash of the code is kept. failures counts the wrong tries; the row is
-- deleted at the limit. proved_for holds a hash of the sign-in that proved the
-- code, so that the code works for that sign-in alone and only once. A replica
-- of the previous release does not know the table.
CREATE TABLE mfa_enrolment_codes (
    tenant_id  text NOT NULL,
    user_id    uuid NOT NULL,
    source     text NOT NULL CHECK (source IN ('email', 'admin')),
    code_hash  bytea NOT NULL,
    failures   smallint NOT NULL DEFAULT 0,
    proved_for bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, user_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

-- +goose Down
DROP TABLE mfa_enrolment_codes;
