-- name: PutEnrolmentCode :exec
-- One open code per user: a new one replaces the old one and its proof.
INSERT INTO mfa_enrolment_codes AS c (tenant_id, user_id, source, code_hash, expires_at)
VALUES (@tenant_id, @user_id, @source, @code_hash, now() + make_interval(secs => @ttl_seconds::float8))
ON CONFLICT (tenant_id, user_id) DO UPDATE
SET source = EXCLUDED.source, code_hash = EXCLUDED.code_hash, failures = 0, proved_for = NULL,
    created_at = now(), expires_at = EXCLUDED.expires_at;

-- name: LockEnrolmentCode :one
-- The row lock makes the tries count one after the other, also on two replicas.
SELECT source, code_hash, failures, proved_for FROM mfa_enrolment_codes
WHERE tenant_id = @tenant_id AND user_id = @user_id AND expires_at > now()
FOR UPDATE;

-- name: FailEnrolmentCode :exec
UPDATE mfa_enrolment_codes SET failures = failures + 1
WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: ProveEnrolmentCode :exec
-- The proof lasts as long as it takes to set up an app.
UPDATE mfa_enrolment_codes
SET proved_for = @proved_for, expires_at = now() + make_interval(secs => @ttl_seconds::float8)
WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: EnrolmentCodeProved :one
SELECT count(*) FROM mfa_enrolment_codes
WHERE tenant_id = @tenant_id AND user_id = @user_id AND proved_for = @proved_for AND expires_at > now();

-- name: DeleteEnrolmentCode :execrows
DELETE FROM mfa_enrolment_codes WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: PurgeEnrolmentCodes :execrows
-- Runs over all tenants.
DELETE FROM mfa_enrolment_codes WHERE expires_at <= now();
