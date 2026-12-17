-- +goose Up
-- Counters of sign-in attempts, shared by all replicas. The key is a hash, so
-- the table holds no email addresses or IP addresses.
CREATE TABLE rate_limits (
    tenant_id    text NOT NULL REFERENCES tenants (id),
    key          bytea NOT NULL,
    attempts     integer NOT NULL,
    window_start timestamptz NOT NULL,
    locked_until timestamptz,
    PRIMARY KEY (tenant_id, key)
);

CREATE INDEX rate_limits_window ON rate_limits (window_start);

-- +goose Down
DROP TABLE rate_limits;
