-- name: AllowSAMLWrite :exec
-- Lets this transaction change rows of kind saml in clients (see the trigger
-- clients_saml_guard). Only the SAML client store calls it.
SELECT set_config('tugra.saml_write', 'on', true);

-- name: CreateSAMLClientRow :exec
INSERT INTO clients (tenant_id, id, name, public, grants, management_api, audience, disabled, kind)
VALUES (@tenant_id, @id, @name, false, '{}', false, '', @disabled, 'saml');

-- name: UpdateSAMLClientRow :execrows
UPDATE clients SET name = @name, disabled = @disabled, updated_at = now()
WHERE tenant_id = @tenant_id AND id = @id AND kind = 'saml';

-- name: DeleteSAMLClientRow :execrows
DELETE FROM clients WHERE tenant_id = @tenant_id AND id = @id AND kind = 'saml';

-- name: CreateSAMLClient :exec
INSERT INTO saml_clients (tenant_id, client_id, entity_id, acs_urls, default_acs, name_id_format, sign, attribute_map,
    required_roles, require_signed_requests, certificates, session_seconds, metadata_url, metadata_read_at)
VALUES (@tenant_id, @client_id, @entity_id, @acs_urls, @default_acs, @name_id_format, @sign, @attribute_map,
    @required_roles, @require_signed_requests, @certificates, @session_seconds, @metadata_url, @metadata_read_at);

-- name: UpdateSAMLClient :execrows
UPDATE saml_clients SET entity_id = @entity_id, acs_urls = @acs_urls, default_acs = @default_acs,
    name_id_format = @name_id_format, sign = @sign, attribute_map = @attribute_map, required_roles = @required_roles,
    require_signed_requests = @require_signed_requests, certificates = @certificates, session_seconds = @session_seconds,
    metadata_url = @metadata_url, metadata_read_at = @metadata_read_at, updated_at = now()
WHERE tenant_id = @tenant_id AND client_id = @client_id;

-- name: GetSAMLClient :one
SELECT c.id, c.name, c.disabled, s.entity_id, s.acs_urls, s.default_acs, s.name_id_format, s.sign, s.attribute_map,
       s.required_roles, s.require_signed_requests, s.certificates, s.session_seconds, s.metadata_url, s.metadata_read_at
FROM clients c JOIN saml_clients s ON s.tenant_id = c.tenant_id AND s.client_id = c.id
WHERE c.tenant_id = @tenant_id AND c.id = @id AND c.kind = 'saml';

-- name: ListSAMLClients :many
SELECT c.id, c.name, c.disabled, s.entity_id, s.acs_urls, s.default_acs, s.name_id_format, s.sign, s.attribute_map,
       s.required_roles, s.require_signed_requests, s.certificates, s.session_seconds, s.metadata_url, s.metadata_read_at
FROM clients c JOIN saml_clients s ON s.tenant_id = c.tenant_id AND s.client_id = c.id
WHERE c.tenant_id = @tenant_id AND c.kind = 'saml' AND c.id COLLATE "C" > @after::text
ORDER BY c.id COLLATE "C" LIMIT @max_rows::int;

-- name: CountSAMLClients :one
SELECT count(*) FROM clients WHERE tenant_id = @tenant_id AND kind = 'saml';

-- name: LockSAMLClients :exec
-- Serializes the creation of SAML clients of a tenant, so that the limit holds.
SELECT pg_advisory_xact_lock(hashtextextended('saml_clients/' || @tenant_id::text, 0));

-- name: LockSAMLSigningKeys :exec
-- Serializes the changes of the signing keys of a tenant, across replicas.
SELECT pg_advisory_xact_lock(hashtextextended('saml_signing_keys/' || @tenant_id::text, 0));

-- name: SAMLClientRolesExist :one
SELECT count(*) FROM roles WHERE tenant_id = @tenant_id AND id = ANY (@ids::text[]);

-- name: InsertSAMLSigningKey :one
-- The private key is sealed with the id, so the row is written with a
-- placeholder and then sealed by SealSAMLSigningKey in the same transaction.
INSERT INTO saml_signing_keys (tenant_id, state, certificate, private_key, not_after, publish_days, activated_at)
VALUES (@tenant_id, @state, @certificate, ''::bytea, @not_after, @publish_days,
        CASE WHEN @state::text = 'active' THEN now() END)
RETURNING id;

-- name: SealSAMLSigningKey :execrows
UPDATE saml_signing_keys SET private_key = @private_key WHERE tenant_id = @tenant_id AND id = @id AND private_key = ''::bytea;

-- name: SAMLSigningKeys :many
-- The keys of a tenant that are not deleted, with the age of the preparation by
-- the clock of the database.
SELECT id, state, certificate, private_key, not_after, publish_days, created_at, activated_at, retired_at, now()::timestamptz AS db_now
FROM saml_signing_keys WHERE tenant_id = @tenant_id
ORDER BY created_at, id;

-- name: SAMLPublishedKeys :many
-- The certificates that the metadata lists: the active, the prepared, and the
-- retired ones within the overlap.
SELECT id, state, certificate, not_after, created_at, activated_at, retired_at
FROM saml_signing_keys
WHERE tenant_id = @tenant_id AND (state <> 'retired' OR retired_at > now() - make_interval(secs => @overlap_seconds::float8))
ORDER BY CASE state WHEN 'active' THEN 0 WHEN 'prepared' THEN 1 ELSE 2 END, created_at;

-- name: RetireSAMLSigningKey :execrows
UPDATE saml_signing_keys SET state = 'retired', retired_at = now()
WHERE tenant_id = @tenant_id AND state = 'active';

-- name: ActivateSAMLSigningKey :execrows
-- Only a key that has been published for publish_days.
UPDATE saml_signing_keys SET state = 'active', activated_at = now()
WHERE tenant_id = @tenant_id AND id = @id AND state = 'prepared'
  AND created_at <= now() - make_interval(days => publish_days);

-- name: DeleteSAMLPreparedKey :execrows
DELETE FROM saml_signing_keys WHERE tenant_id = @tenant_id AND state = 'prepared';

-- name: PurgeSAMLSigningKeys :execrows
-- Across all tenants: keys that were retired longer ago than the overlap.
DELETE FROM saml_signing_keys WHERE state = 'retired' AND retired_at <= now() - make_interval(secs => @overlap_seconds::float8);

-- name: SAMLKeysNeedingPreparation :many
-- Across all tenants: tenants whose active key ends within the window and that
-- have no prepared key.
SELECT a.tenant_id FROM saml_signing_keys a
WHERE a.state = 'active' AND a.not_after <= now() + make_interval(secs => @window_seconds::float8)
  AND NOT EXISTS (SELECT 1 FROM saml_signing_keys p WHERE p.tenant_id = a.tenant_id AND p.state = 'prepared');

-- name: SAMLActiveKeyEnd :one
-- Across all tenants: the earliest end of an active signing certificate, in
-- seconds from now (negative if one has ended); no row without any.
SELECT (extract(epoch FROM not_after - now()))::float8 AS seconds FROM saml_signing_keys WHERE state = 'active' ORDER BY not_after LIMIT 1;

-- name: SAMLKeysToReencrypt :many
SELECT tenant_id, id, private_key FROM saml_signing_keys
WHERE substring(private_key FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea
ORDER BY tenant_id, id;

-- name: CountSAMLKeysToReencrypt :one
SELECT count(*) FROM saml_signing_keys
WHERE substring(private_key FROM 1 FOR octet_length(@current_prefix::bytea)) <> @current_prefix::bytea;

-- name: CountSAMLKeysUnderUnknownKey :one
SELECT count(*) FROM saml_signing_keys WHERE NOT EXISTS (
    SELECT 1 FROM unnest(@known_prefixes::bytea[]) AS known
    WHERE substring(private_key FROM 1 FOR octet_length(known)) = known
);

-- name: ReencryptSAMLKey :execrows
UPDATE saml_signing_keys SET private_key = @private_key WHERE tenant_id = @tenant_id AND id = @id AND private_key = @previous;

-- name: GetSAMLNameID :one
SELECT name_id FROM saml_name_ids WHERE tenant_id = $1 AND client_id = $2 AND user_id = $3;

-- name: RecordSAMLNameID :one
-- The first name identifier released to the application for the user stays. A
-- name that another user has got violates the unique constraint.
INSERT INTO saml_name_ids (tenant_id, client_id, user_id, name_id) VALUES ($1, $2, $3, $4)
ON CONFLICT (tenant_id, client_id, user_id) DO UPDATE SET name_id = saml_name_ids.name_id
RETURNING name_id;

-- name: StoredSAMLCertificates :many
-- Every stored certificate of an identity provider or an application, of all
-- tenants: the start of the server warns about the ones that are too weak.
SELECT tenant_id, provider AS id, saml_certs AS certificates, 'identity provider'::text AS kind
FROM identity_providers WHERE saml AND cardinality(saml_certs) > 0
UNION ALL
SELECT tenant_id, client_id, certificates, 'application'::text
FROM saml_clients WHERE cardinality(certificates) > 0
ORDER BY 1, 4, 2;
