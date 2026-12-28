-- +goose Up
-- Consent per client (#424). A client may require that the user agrees before
-- it gets tokens. It is off by default, so clients of the previous release
-- behave as before. A row of consents holds the scopes that a user granted to a
-- client. It goes with the user and with the client.
ALTER TABLE clients ADD COLUMN require_consent boolean NOT NULL DEFAULT false;

CREATE TABLE consents (
    tenant_id  text        NOT NULL,
    user_id    uuid        NOT NULL,
    client_id  text        NOT NULL,
    scopes     text[]      NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id, client_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX consents_client ON consents (tenant_id, client_id);

-- +goose Down
DROP TABLE consents;
ALTER TABLE clients DROP COLUMN require_consent;
