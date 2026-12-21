-- +goose Up
-- Whether the email address of a user is verified. A change of the address
-- clears the flag in the database itself, so that a replica of the previous
-- release, which does not know the column, cannot keep it on a new address.
ALTER TABLE users ADD COLUMN email_verified boolean NOT NULL DEFAULT false;

-- +goose StatementBegin
CREATE FUNCTION clear_email_verified() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.email_verified := false;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER users_email_change_clears_verified
    BEFORE UPDATE OF email ON users
    FOR EACH ROW WHEN (NEW.email IS DISTINCT FROM OLD.email)
    EXECUTE FUNCTION clear_email_verified();

-- +goose Down
DROP TRIGGER users_email_change_clears_verified ON users;
DROP FUNCTION clear_email_verified;
ALTER TABLE users DROP COLUMN email_verified;
