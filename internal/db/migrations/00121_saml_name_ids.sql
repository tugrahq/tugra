-- +goose Up
-- The name identifiers that were released to a SAML application as an email
-- address (issue #334, step 2b). The first address that an application got for
-- a user is kept and released again, and no other user of that application can
-- get the same address: an address that is changed, or given to somebody else
-- after the first person left, would otherwise sign the new person in to the
-- account of the old one at the application. There is no foreign key to users:
-- the row outlives the user on purpose, and goes with the client.
CREATE TABLE saml_name_ids (
    tenant_id  text        NOT NULL,
    client_id  text        NOT NULL,
    user_id    uuid        NOT NULL,
    name_id    text        NOT NULL CHECK (name_id <> '' AND octet_length(name_id) <= 2048),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, client_id, user_id),
    UNIQUE (tenant_id, client_id, name_id),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE
);

-- +goose Down
DROP TABLE saml_name_ids;
