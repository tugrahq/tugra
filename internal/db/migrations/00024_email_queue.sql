-- +goose Up
-- Emails that wait to be sent. The payload, which holds the address and links
-- with live tokens, is encrypted with the encryption key. A row is deleted when
-- its message is sent, given up or expired.
CREATE TABLE email_queue (
    tenant_id       text NOT NULL,
    id              text NOT NULL,
    user_id         uuid NOT NULL,
    kind            text NOT NULL CHECK (octet_length(kind) BETWEEN 1 AND 64),
    payload         bytea NOT NULL,
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX email_queue_due ON email_queue (next_attempt_at);
CREATE INDEX email_queue_user ON email_queue (tenant_id, user_id);

-- +goose Down
DROP TABLE email_queue;
