-- +goose Up
-- Authorization requests that wait for the user to sign in on the built-in
-- page. The id is random and only its hash is stored. The data belongs to the
-- authorization endpoint and is never a secret. A request is deleted when it is
-- used, when its client goes, and by the maintenance task after it expired.
CREATE TABLE login_requests (
    tenant_id  text NOT NULL REFERENCES tenants (id),
    id_hash    bytea NOT NULL,
    client_id  text NOT NULL,
    login_hint text NOT NULL DEFAULT '',
    data       bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id_hash),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX login_requests_expires ON login_requests (expires_at);

-- +goose Down
DROP TABLE login_requests;
