-- +goose Up
-- Phone number verification. Expand only: new tables, which the previous
-- release does not know.
--
-- sms_settings: the one webhook of the installation that sends a text message
-- (the row of the tenant "system"). The secret signs the body and is encrypted
-- with the encryption key. Without a row the feature is off.
CREATE TABLE sms_settings (
    tenant_id   text PRIMARY KEY REFERENCES tenants (id) CHECK (tenant_id = 'system'),
    webhook_url text NOT NULL CHECK (octet_length(webhook_url) BETWEEN 1 AND 2048),
    secret      bytea NOT NULL
);

-- user_phones: the phone number of a user (E.164) and whether the user proved
-- it. A verified number belongs to one user of the tenant: the partial unique
-- index decides a race between two users who verify the same number.
CREATE TABLE user_phones (
    tenant_id   text NOT NULL,
    user_id     uuid NOT NULL,
    phone       text NOT NULL CHECK (phone ~ '^\+[1-9][0-9]{6,14}$'),
    verified    boolean NOT NULL DEFAULT false,
    verified_at timestamptz,
    PRIMARY KEY (tenant_id, user_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX user_phones_verified ON user_phones (tenant_id, phone) WHERE verified;

-- phone_codes: the code that was sent to a number, one per user. Only a keyed
-- hash is kept. failures counts the wrong tries; the row is deleted at the
-- limit and when the code is used.
CREATE TABLE phone_codes (
    tenant_id  text NOT NULL,
    user_id    uuid NOT NULL,
    phone      text NOT NULL,
    code_hash  bytea NOT NULL,
    failures   smallint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, user_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

-- sms_queue: text messages that wait to be sent, like email_queue. The payload,
-- which holds the number and the code, is encrypted with the encryption key.
CREATE TABLE sms_queue (
    tenant_id       text NOT NULL,
    id              text NOT NULL,
    user_id         uuid NOT NULL,
    payload         bytea NOT NULL,
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX sms_queue_due ON sms_queue (next_attempt_at);
CREATE INDEX sms_queue_user ON sms_queue (tenant_id, user_id);

-- +goose Down
DROP TABLE sms_queue;
DROP TABLE phone_codes;
DROP TABLE user_phones;
DROP TABLE sms_settings;
