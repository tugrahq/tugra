-- +goose Up
-- Commands of the binary, such as `tugra mfa reset`, record what they do.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_check
    CHECK (actor_type IN ('user', 'client', 'anonymous', 'configuration', 'command_line'));

-- +goose Down
-- NOT VALID, so that events of the command line stay.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_check
    CHECK (actor_type IN ('user', 'client', 'anonymous', 'configuration')) NOT VALID;
