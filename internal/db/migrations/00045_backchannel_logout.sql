-- +goose Up
-- OpenID Connect Back-Channel Logout. A client has an address that Tugra calls
-- when a session of the client ends, and may say that the logout token must
-- carry the session id. A client of the previous release has neither, which is
-- what the defaults say.
ALTER TABLE clients
    ADD COLUMN backchannel_logout_uri                text    NOT NULL DEFAULT '',
    ADD COLUMN backchannel_logout_session_required boolean NOT NULL DEFAULT false;

-- Logout tokens that wait to be sent. A row names the session that ended and
-- not the token: a new token is signed for every attempt. It has no foreign key
-- to the user, so the row outlives the user and the session rows. It goes with
-- the client. next_attempt_at, attempts and expires_at are the retry: a row is
-- deleted when it is sent, given up or expired. host is the host of the address
-- when the row was queued, only to limit how many requests go to one host.
CREATE TABLE backchannel_logout_queue (
    tenant_id       text NOT NULL,
    id              uuid NOT NULL DEFAULT gen_random_uuid(),
    client_id       text NOT NULL,
    user_id         uuid NOT NULL,
    session_id      uuid NOT NULL,
    host            text NOT NULL DEFAULT '',
    attempts        integer NOT NULL DEFAULT 0,
    created_at      timestamptz NOT NULL DEFAULT now(),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL DEFAULT now() + interval '10 minutes',
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX backchannel_logout_queue_due ON backchannel_logout_queue (next_attempt_at);
CREATE INDEX backchannel_logout_queue_tenant ON backchannel_logout_queue (tenant_id, created_at);

-- Every way a session ends (the end session endpoint, an administrator, a
-- password change, a user who is disabled or deleted, a refresh token that is
-- used twice, the sweep of the maintenance task) is an update of ended_at, so
-- one trigger sees them all, in the transaction of the change. Only a session
-- that got an ID token (the openid scope) has a sid that the client knows, and
-- only a client with an address is told. A replica of the previous release
-- ends sessions in the same way, so it queues them too.
-- +goose StatementBegin
CREATE FUNCTION backchannel_logout_enqueue() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF 'openid' = ANY (NEW.scopes) THEN
        INSERT INTO backchannel_logout_queue (tenant_id, client_id, user_id, session_id, host)
        SELECT NEW.tenant_id, c.id, NEW.user_id, NEW.id,
               lower(coalesce(substring(c.backchannel_logout_uri FROM '^https?://(\[[^\]]*\]|[^/:?#]*)'), ''))
        FROM clients c
        WHERE c.tenant_id = NEW.tenant_id AND c.id = NEW.client_id AND c.backchannel_logout_uri <> '';
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER sessions_backchannel_logout
    AFTER UPDATE OF ended_at ON sessions
    FOR EACH ROW
    WHEN (OLD.ended_at IS NULL AND NEW.ended_at IS NOT NULL)
    EXECUTE FUNCTION backchannel_logout_enqueue();

-- +goose Down
DROP TRIGGER sessions_backchannel_logout ON sessions;
DROP FUNCTION backchannel_logout_enqueue();
DROP TABLE backchannel_logout_queue;
ALTER TABLE clients
    DROP COLUMN backchannel_logout_session_required,
    DROP COLUMN backchannel_logout_uri;
