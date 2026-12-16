-- +goose Up
CREATE TABLE permissions (
    tenant_id  text NOT NULL REFERENCES tenants (id),
    name       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name)
);

CREATE TABLE roles (
    tenant_id  text NOT NULL REFERENCES tenants (id),
    id         text NOT NULL,
    name       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

-- Every foreign key carries tenant_id, so a row cannot point into another tenant.
CREATE TABLE role_permissions (
    tenant_id  text NOT NULL,
    role_id    text NOT NULL,
    permission text NOT NULL,
    -- Tugra's own permissions are built in; all others must exist in the tenant.
    application_permission text GENERATED ALWAYS AS (
        CASE WHEN permission LIKE 'tugra:%' THEN NULL ELSE permission END) STORED,
    PRIMARY KEY (tenant_id, role_id, permission),
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, application_permission) REFERENCES permissions (tenant_id, name) ON DELETE CASCADE
);

CREATE TABLE user_roles (
    tenant_id text NOT NULL,
    user_id   uuid NOT NULL,
    role_id   text NOT NULL,
    PRIMARY KEY (tenant_id, user_id, role_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, id) ON DELETE CASCADE
);

-- +goose Down
DROP TABLE user_roles;
DROP TABLE role_permissions;
DROP TABLE roles;
DROP TABLE permissions;
