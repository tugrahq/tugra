-- +goose Up
CREATE TABLE clients (
    tenant_id      text NOT NULL REFERENCES tenants (id),
    id             text NOT NULL,
    name           text NOT NULL,
    public         boolean NOT NULL,
    grants         text[] NOT NULL,
    management_api boolean NOT NULL,
    audience       text NOT NULL, -- empty: the client's own id
    disabled       boolean NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, id, public),
    CHECK (grants <@ ARRAY['authorization_code', 'refresh_token', 'client_credentials', 'direct_sign_in']),
    CHECK (NOT public OR grants <@ ARRAY['authorization_code', 'refresh_token']),
    CHECK (id <> 'tugra' AND audience <> 'tugra')
);

-- Secrets and roles reference a client together with public = false, so that a
-- public client can have neither and a client holding one cannot become public.
CREATE TABLE client_secrets (
    tenant_id     text NOT NULL,
    client_id     text NOT NULL,
    slot          smallint NOT NULL CHECK (slot IN (1, 2)),
    hash          bytea NOT NULL,
    client_public boolean NOT NULL DEFAULT false CHECK (NOT client_public),
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, client_id, slot),
    FOREIGN KEY (tenant_id, client_id, client_public) REFERENCES clients (tenant_id, id, public) ON DELETE CASCADE
);

CREATE TABLE client_roles (
    tenant_id     text NOT NULL,
    client_id     text NOT NULL,
    role_id       text NOT NULL,
    client_public boolean NOT NULL DEFAULT false CHECK (NOT client_public),
    PRIMARY KEY (tenant_id, client_id, role_id),
    FOREIGN KEY (tenant_id, client_id, client_public) REFERENCES clients (tenant_id, id, public) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, id) ON DELETE CASCADE
);

-- +goose Down
DROP TABLE client_roles;
DROP TABLE client_secrets;
DROP TABLE clients;
