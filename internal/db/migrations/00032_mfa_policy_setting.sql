-- +goose Up
-- The system realm has settings in the configuration file now, and the file
-- owns them as a whole: the kind "settings" of the realm "system". The column
-- tenants.mfa_policy is from the previous migration. The constraint only gets
-- wider, so a replica of the previous release writes the same rows as before.
ALTER TABLE config_objects DROP CONSTRAINT config_objects_kind_check;
ALTER TABLE config_objects
    ADD CONSTRAINT config_objects_kind_check CHECK (kind IN ('tenant', 'permission', 'role', 'client', 'settings'));

-- +goose Down
DELETE FROM config_objects WHERE kind = 'settings';
ALTER TABLE config_objects DROP CONSTRAINT config_objects_kind_check;
ALTER TABLE config_objects
    ADD CONSTRAINT config_objects_kind_check CHECK (kind IN ('tenant', 'permission', 'role', 'client'));
