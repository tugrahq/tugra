-- +goose Up
-- Tugra as a SAML 2.0 identity provider (issue #334, step 2a): applications that
-- only speak SAML are registered as clients of kind 'saml'. Only columns and
-- tables are added, so the previous release runs on this schema; what it could
-- do to a 'saml' row is stopped by the trigger below.
ALTER TABLE clients ADD COLUMN kind text NOT NULL DEFAULT 'oidc' CHECK (kind IN ('oidc', 'saml'));

-- A SAML client can never get a token or sign in with OpenID Connect: no grants,
-- not public, no redirect URI, no management API, no scopes, no login page.
ALTER TABLE clients ADD CONSTRAINT clients_saml_check CHECK (
    kind <> 'saml' OR (
        grants = '{}' AND NOT public AND NOT management_api AND audience = ''
        AND redirect_uris = '{}' AND post_logout_redirect_uris = '{}' AND scopes = '{}'
        AND login_url = '' AND login_client = '' AND backchannel_logout_uri = ''
    ));

-- A row of kind 'saml' is changed or deleted only by a session that says so
-- (the SAML store sets tugra.saml_write for its transaction). The previous
-- release lists a 'saml' row as an ordinary client and would let an
-- administrator edit or delete it, or the file prune it; with this trigger its
-- statement fails and the row stays. The kind never changes.
-- +goose StatementBegin
CREATE FUNCTION clients_saml_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.kind IS DISTINCT FROM OLD.kind THEN
        RAISE EXCEPTION 'the kind of a client does not change' USING ERRCODE = '23514';
    END IF;
    IF coalesce(current_setting('tugra.saml_write', true), '') <> 'on' THEN
        RAISE EXCEPTION 'a SAML client is changed through the SAML client API only' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER clients_saml_guard
    BEFORE UPDATE OR DELETE ON clients
    FOR EACH ROW
    WHEN (OLD.kind = 'saml')
    EXECUTE FUNCTION clients_saml_guard();

-- The settings of an application that signs in with SAML, one row per client of
-- kind 'saml'. entity_id is what the application calls itself in a request.
-- acs_urls are the only places a response is sent to (POST binding), default_acs
-- is one of them. certificates are the signing certificates of the application
-- (base64 DER) for signed requests. There is no automatic refresh of metadata:
-- an address or an entity id changes only by an administrator.
CREATE TABLE saml_clients (
    tenant_id               text    NOT NULL,
    client_id               text    NOT NULL,
    entity_id               text    NOT NULL CHECK (octet_length(entity_id) BETWEEN 1 AND 512),
    acs_urls                text[]  NOT NULL CHECK (cardinality(acs_urls) BETWEEN 1 AND 5),
    default_acs             text    NOT NULL,
    name_id_format          text    NOT NULL DEFAULT 'persistent' CHECK (name_id_format IN ('persistent', 'emailAddress')),
    sign                    text    NOT NULL DEFAULT 'assertion' CHECK (sign IN ('assertion', 'response', 'both')),
    attribute_map           jsonb   NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(attribute_map) = 'array' AND jsonb_array_length(attribute_map) <= 20),
    required_roles          text[]  NOT NULL DEFAULT '{}'::text[] CHECK (cardinality(required_roles) <= 20),
    require_signed_requests boolean NOT NULL DEFAULT false,
    certificates            text[]  NOT NULL DEFAULT '{}'::text[] CHECK (cardinality(certificates) <= 5),
    session_seconds         integer NOT NULL DEFAULT 28800 CHECK (session_seconds BETWEEN 300 AND 86400),
    metadata_url            text    NOT NULL DEFAULT '' CHECK (octet_length(metadata_url) <= 1024),
    metadata_read_at        timestamptz,
    created_at              timestamptz NOT NULL DEFAULT now(),
    updated_at              timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, client_id),
    UNIQUE (tenant_id, entity_id),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE,
    CHECK (default_acs = ANY (acs_urls)),
    CHECK (NOT require_signed_requests OR cardinality(certificates) > 0)
);

-- The signing keys of the SAML responses of a tenant, apart from the keys of the
-- realm (see docs/decisions.md, "SAML identity provider"). A key is prepared
-- (published in the metadata, not used), then active (the one key that signs),
-- then retired (still published until retired_at plus the overlap, then
-- deleted). certificate is DER, private_key is PKCS#8 encrypted with the
-- encryption key. publish_days is how long a prepared key has to be published
-- before it may be activated.
CREATE TABLE saml_signing_keys (
    tenant_id    text        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id           uuid        NOT NULL DEFAULT gen_random_uuid(),
    state        text        NOT NULL CHECK (state IN ('prepared', 'active', 'retired')),
    certificate  bytea       NOT NULL,
    private_key  bytea       NOT NULL,
    not_after    timestamptz NOT NULL,
    publish_days integer     NOT NULL DEFAULT 14 CHECK (publish_days BETWEEN 1 AND 90),
    created_at   timestamptz NOT NULL DEFAULT now(),
    activated_at timestamptz,
    retired_at   timestamptz,
    PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX saml_signing_keys_one_active ON saml_signing_keys (tenant_id) WHERE state = 'active';
CREATE UNIQUE INDEX saml_signing_keys_one_prepared ON saml_signing_keys (tenant_id) WHERE state = 'prepared';

-- +goose Down
DROP TABLE saml_signing_keys;
DROP TABLE saml_clients;
DROP TRIGGER clients_saml_guard ON clients;
DROP FUNCTION clients_saml_guard();
ALTER TABLE clients DROP CONSTRAINT clients_saml_check;
ALTER TABLE clients DROP COLUMN kind;
