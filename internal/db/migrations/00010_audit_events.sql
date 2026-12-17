-- +goose Up
-- What happened, who did it and to what. Nothing here is secret: events are
-- built from ids, names and states, never from passwords, tokens or secrets.
CREATE TABLE audit_events (
    tenant_id   text NOT NULL REFERENCES tenants (id),
    id          bigint GENERATED ALWAYS AS IDENTITY,
    at          timestamptz NOT NULL DEFAULT now(),
    action      text NOT NULL,
    outcome     text NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    actor_type  text NOT NULL CHECK (actor_type IN ('user', 'client', 'anonymous')),
    actor_id    text NOT NULL,
    actor_realm text NOT NULL,
    target_type text NOT NULL,
    target_id   text NOT NULL,
    details     jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(details) = 'object'),
    PRIMARY KEY (tenant_id, id)
);

-- +goose Down
DROP TABLE audit_events;
