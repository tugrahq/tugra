-- +goose Up
CREATE TABLE signing_keys (
    tenant_id   text NOT NULL REFERENCES tenants (id),
    kid         text NOT NULL,
    private_key bytea NOT NULL, -- PKCS #8, encrypted with TUGRA_ENCRYPTION_KEY
    public_key  bytea NOT NULL, -- PKIX
    created_at  timestamptz NOT NULL DEFAULT now(),
    retired_at  timestamptz,    -- set when the key stops signing
    PRIMARY KEY (tenant_id, kid)
);

-- One key signs at a time.
CREATE UNIQUE INDEX signing_keys_active ON signing_keys (tenant_id) WHERE retired_at IS NULL;

-- +goose Down
DROP TABLE signing_keys;
