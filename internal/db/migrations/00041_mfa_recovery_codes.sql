-- +goose Up
-- One-time recovery codes for the TOTP factor of a user: the way back in after
-- the device is lost. Only a keyed hash of a code is kept (HMAC-SHA-256 with a
-- key that comes from the encryption key, bound to the tenant and the user), so
-- that a copy of the table alone cannot be searched for the 2^50 codes. A used
-- code is deleted: the row is the code, and the delete decides who used it.
-- The codes exist only while the factor does. A replica of the previous release
-- does not know the table, and deletes a factor without its codes, which the
-- purge of the second factors then cleans up.
CREATE TABLE mfa_recovery_codes (
    tenant_id  text NOT NULL,
    user_id    uuid NOT NULL,
    code_hash  bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id, code_hash),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

-- +goose Down
DROP TABLE mfa_recovery_codes;
