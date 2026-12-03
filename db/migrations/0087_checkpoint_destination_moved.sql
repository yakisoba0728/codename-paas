-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION recovery_checkpoint_subject_valid(kind text, subject text, installation uuid)
RETURNS boolean LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER SET search_path = pg_catalog
AS $subject_ref$
SELECT octet_length(subject) <= 256 AND CASE kind
    WHEN 'destination-moved' THEN subject ~ ('^installation/' || installation::text || '/destination/[0-9a-f]{64}$')
        AND split_part(subject, '/', 4) <> repeat('0', 64)
    WHEN 'trust-advanced' THEN subject = 'installation/' || installation::text
    WHEN 'account-disabled' THEN subject ~ ('^user/' || id || '$')
    WHEN 'account-deleted' THEN subject ~ ('^user/' || id || '$')
    WHEN 'session-revoked' THEN subject ~ ('^user/' || id || '/session/' || id || '$')
    WHEN 'role-removed' THEN subject ~ ('^org/' || id || '/(member/' || id || '|project/' || id || '/grant/' || id || ')$')
    WHEN 'token-revoked' THEN subject ~ ('^org/' || id || '/token/' || id || '$')
    WHEN 'certificate-revoked' THEN subject ~ ('^org/' || id || '/node/' || id || '(/cert/([0-9a-f]{2}){1,20})?$')
    WHEN 'provider-revoked' THEN subject ~ ('^org/' || id || '/provider/' || id || '$')
    ELSE false END
FROM (VALUES ('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}')) AS canonical(id);
$subject_ref$;
-- +goose StatementEnd
ALTER TABLE recovery_checkpoint_entries DROP CONSTRAINT recovery_checkpoint_entries_event_kind_check;
ALTER TABLE recovery_checkpoint_entries ADD CONSTRAINT recovery_checkpoint_entries_event_kind_check
    CHECK (event_kind IN ('token-revoked','session-revoked','certificate-revoked','provider-revoked','account-disabled','account-deleted','role-removed','trust-advanced','destination-moved'));

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE recovery_checkpoint_entries DROP CONSTRAINT recovery_checkpoint_entries_event_kind_check;
ALTER TABLE recovery_checkpoint_entries ADD CONSTRAINT recovery_checkpoint_entries_event_kind_check
    CHECK (event_kind IN ('token-revoked','session-revoked','certificate-revoked','provider-revoked','account-disabled','account-deleted','role-removed','trust-advanced'));

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION recovery_checkpoint_subject_valid(kind text, subject text, installation uuid)
RETURNS boolean LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER SET search_path = pg_catalog
AS $subject_ref$
SELECT octet_length(subject) <= 256 AND CASE kind
    WHEN 'trust-advanced' THEN subject = 'installation/' || installation::text
    WHEN 'account-disabled' THEN subject ~ ('^user/' || id || '$')
    WHEN 'account-deleted' THEN subject ~ ('^user/' || id || '$')
    WHEN 'session-revoked' THEN subject ~ ('^user/' || id || '/session/' || id || '$')
    WHEN 'role-removed' THEN subject ~ ('^org/' || id || '/(member/' || id || '|project/' || id || '/grant/' || id || ')$')
    WHEN 'token-revoked' THEN subject ~ ('^org/' || id || '/token/' || id || '$')
    WHEN 'certificate-revoked' THEN subject ~ ('^org/' || id || '/node/' || id || '(/cert/([0-9a-f]{2}){1,20})?$')
    WHEN 'provider-revoked' THEN subject ~ ('^org/' || id || '/provider/' || id || '$')
    ELSE false END
FROM (VALUES ('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}')) AS canonical(id);
$subject_ref$;
-- +goose StatementEnd
