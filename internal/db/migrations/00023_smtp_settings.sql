-- +goose Up
-- The SMTP server that sends the mail of a tenant. The row of the tenant
-- "system" is the server of every tenant that has none. The password is
-- encrypted with the encryption key, empty if the server needs none.
CREATE TABLE smtp_settings (
    tenant_id    text PRIMARY KEY REFERENCES tenants (id),
    host         text NOT NULL CHECK (octet_length(host) <= 253),
    port         integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    security     text NOT NULL CHECK (security IN ('starttls', 'tls')),
    username     text NOT NULL DEFAULT '',
    password     bytea NOT NULL DEFAULT '',
    from_address text NOT NULL,
    from_name    text NOT NULL DEFAULT '',
    -- Only in the row of "system": the domains a tenant administrator may send from.
    allowed_sender_domains text[] NOT NULL DEFAULT '{}',
    -- Written by a system administrator or the configuration file, so the server
    -- may be in a private network.
    trusted boolean NOT NULL,
    -- Defined by the configuration file, so the API cannot change it.
    config_locked boolean NOT NULL DEFAULT false
);

-- +goose Down
DROP TABLE smtp_settings;
