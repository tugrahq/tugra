-- +goose Up
-- SAML 2.0 identity providers. A SAML provider is a row of identity_providers
-- with saml = true: its issuer is the entity id of the identity provider, its
-- client_id is the entity id of Tugra, and client_secret stays empty, so the
-- sign-in page of the previous release (its query needs a client secret for a
-- generic provider) does not list it. Expand only: columns are added with
-- defaults and one table is created.
ALTER TABLE identity_providers
    ADD COLUMN saml               boolean NOT NULL DEFAULT false,
    -- Where the metadata is fetched again from, or empty for pasted metadata.
    ADD COLUMN saml_metadata_url  text    NOT NULL DEFAULT '' CHECK (octet_length(saml_metadata_url) <= 2048),
    -- The single sign-on address (HTTP-Redirect binding) of the provider.
    ADD COLUMN saml_sso_url       text    NOT NULL DEFAULT '' CHECK (octet_length(saml_sso_url) <= 2048),
    -- The signing certificates of the provider, base64 DER, at most 5.
    ADD COLUMN saml_certs         text[]  NOT NULL DEFAULT '{}'::text[] CHECK (cardinality(saml_certs) <= 5),
    ADD COLUMN saml_valid_until   timestamptz,
    ADD COLUMN saml_fetched_at    timestamptz,
    ADD COLUMN saml_email_attr    text    NOT NULL DEFAULT '' CHECK (octet_length(saml_email_attr) <= 255),
    ADD COLUMN saml_name_attr     text    NOT NULL DEFAULT '' CHECK (octet_length(saml_name_attr) <= 255),
    ADD COLUMN saml_subject_attr  text    NOT NULL DEFAULT '' CHECK (octet_length(saml_subject_attr) <= 255);

-- The assertions that were used, so that a response cannot be used twice, also
-- by another replica. The hash is SHA-256 of the issuer and the id of the
-- assertion; the row is of no use after expires_at.
CREATE TABLE saml_assertions (
    tenant_id      text        NOT NULL,
    provider       text        NOT NULL,
    assertion_hash bytea       NOT NULL CHECK (octet_length(assertion_hash) = 32),
    expires_at     timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, provider, assertion_hash),
    FOREIGN KEY (tenant_id, provider) REFERENCES identity_providers (tenant_id, provider) ON DELETE CASCADE
);
CREATE INDEX saml_assertions_expires ON saml_assertions (expires_at);

-- +goose Down
DROP TABLE saml_assertions;
ALTER TABLE identity_providers
    DROP COLUMN saml_subject_attr, DROP COLUMN saml_name_attr, DROP COLUMN saml_email_attr,
    DROP COLUMN saml_fetched_at, DROP COLUMN saml_valid_until, DROP COLUMN saml_certs,
    DROP COLUMN saml_sso_url, DROP COLUMN saml_metadata_url, DROP COLUMN saml;
