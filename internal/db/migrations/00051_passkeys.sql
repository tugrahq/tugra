-- +goose Up
-- Passkeys (WebAuthn credentials) of users. A credential is scoped by the
-- tenant: tenants are paths on one host, so one relying party ID serves them
-- all, and a credential is found only with the tenant of the path. The public
-- key is no secret; credential holds the record of the library (key, flags,
-- counter) as it wants it back, and the columns beside it are what Tugra reads
-- and shows. rp_id is the relying party ID the credential was made for: it
-- cannot change without breaking every credential, so a start with another one
-- is refused while rows exist. Expand only: a new table, which the previous
-- release does not know. A replica of the previous release deletes a user
-- without the rows, which the purge of the second factors then cleans up.
CREATE TABLE passkeys (
    tenant_id       text NOT NULL,
    id              uuid NOT NULL DEFAULT gen_random_uuid(),
    user_id         uuid NOT NULL,
    credential_id   bytea NOT NULL CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    rp_id           text NOT NULL CHECK (rp_id <> '' AND octet_length(rp_id) <= 255),
    name            text NOT NULL CHECK (name <> '' AND octet_length(name) <= 120),
    credential      jsonb NOT NULL,
    sign_count      bigint NOT NULL DEFAULT 0,
    transports      text[] NOT NULL DEFAULT '{}'::text[],
    backup_eligible boolean NOT NULL DEFAULT false,
    backup_state    boolean NOT NULL DEFAULT false,
    user_verified   boolean NOT NULL DEFAULT false,
    clone_warning   boolean NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_used_at    timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, credential_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX passkeys_user ON passkeys (tenant_id, user_id);

-- +goose Down
DROP TABLE passkeys;
