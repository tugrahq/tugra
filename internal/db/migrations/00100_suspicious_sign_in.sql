-- +goose Up
-- Detection of sign-ins from an unseen context. The setting says what the
-- service does with one: nothing (the default), a notice to the user, or a
-- notice and a second factor where it would be skipped. While it is off,
-- nothing is stored.
-- Expand only: a column with a default that the previous release does not read,
-- and a new table that it does not know. A replica of the previous release
-- deletes a user without the rows, which the purge of the contexts then cleans
-- up.
ALTER TABLE tenants
    ADD COLUMN suspicious_sign_in text NOT NULL DEFAULT 'off'
        CHECK (suspicious_sign_in IN ('off', 'notify', 'step_up'));

-- The contexts that a user signed in from: the network of the client address
-- (the /24 of an IPv4 address, the /48 of an IPv6 one, in CIDR form; empty if
-- the address was not known) and a hash of the browser family. Both are
-- personal data. The rows of a user are at most 20 and at most 90 days old, and
-- they go with the user.
CREATE TABLE sign_in_contexts (
    tenant_id  text NOT NULL,
    user_id    uuid NOT NULL,
    network    text NOT NULL CHECK (octet_length(network) <= 64),
    agent      bytea NOT NULL CHECK (octet_length(agent) = 32),
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id, network, agent),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX sign_in_contexts_age ON sign_in_contexts (last_seen);

-- +goose Down
DROP TABLE sign_in_contexts;
ALTER TABLE tenants DROP COLUMN suspicious_sign_in;
