-- +goose Up
-- Which objects the configuration file owns. An object without a row here was
-- made through the API. A released object was in the file and has been removed
-- from it; its digest is the state it had when it was released, so a later
-- apply can tell whether anybody changed it since.
CREATE TABLE config_objects (
    tenant_id text NOT NULL REFERENCES tenants (id),
    kind      text NOT NULL CHECK (kind IN ('tenant', 'permission', 'role', 'client')),
    id        text NOT NULL,
    state     text NOT NULL CHECK (state IN ('owned', 'released')),
    digest    bytea NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, kind, id)
);

-- The revision of the file that was applied last.
CREATE TABLE config_state (
    singleton  boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision   bigint NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_check
    CHECK (actor_type IN ('user', 'client', 'anonymous', 'configuration'));

-- +goose Down
ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_check
    CHECK (actor_type IN ('user', 'client', 'anonymous'));
DROP TABLE config_state;
DROP TABLE config_objects;
