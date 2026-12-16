-- +goose Up
CREATE TABLE tenants (
    id         text PRIMARY KEY CHECK (id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    name       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- The id is part of the token issuer URL.
-- +goose StatementBegin
CREATE FUNCTION reject_tenant_id_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'tenant id is immutable';
END
$$;
-- +goose StatementEnd

CREATE TRIGGER tenants_id_immutable
    BEFORE UPDATE OF id ON tenants
    FOR EACH ROW WHEN (NEW.id IS DISTINCT FROM OLD.id)
    EXECUTE FUNCTION reject_tenant_id_change();

-- System administrators are users of the reserved system realm.
INSERT INTO tenants (id, name) VALUES ('system', 'System');

CREATE TABLE users (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     text NOT NULL REFERENCES tenants (id),
    email         text,
    username      text,
    password_hash text,
    state         text NOT NULL DEFAULT 'active'
                  CHECK (state IN ('invited', 'active', 'suspended', 'deleted')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CHECK (state = 'deleted' OR email IS NOT NULL OR username IS NOT NULL),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, email),
    UNIQUE (tenant_id, username)
);

-- +goose Down
DROP TABLE users;
DROP TABLE tenants;
DROP FUNCTION reject_tenant_id_change;
