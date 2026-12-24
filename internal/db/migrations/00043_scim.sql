-- +goose Up
-- SCIM provisioning. The identifier that the identity source gives a user is
-- stored as it comes and is unique within the tenant. A replica of the previous
-- release ignores the column, and it does not write the new actor type.
ALTER TABLE users
    ADD COLUMN external_id text CHECK (external_id IS NULL OR (external_id <> '' AND octet_length(external_id) <= 255));
CREATE UNIQUE INDEX users_external_id ON users (tenant_id, external_id) WHERE external_id IS NOT NULL;

-- Changes that a SCIM client makes have their own actor type, the client id.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_check
    CHECK (actor_type IN ('user', 'client', 'anonymous', 'configuration', 'command_line', 'scim'));

-- +goose Down
-- NOT VALID, so that events of SCIM clients stay.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_check
    CHECK (actor_type IN ('user', 'client', 'anonymous', 'configuration', 'command_line')) NOT VALID;
DROP INDEX users_external_id;
ALTER TABLE users DROP COLUMN external_id;
