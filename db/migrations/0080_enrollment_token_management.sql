-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE enrollments ADD COLUMN issued_at timestamptz;
GRANT UPDATE (revoked_at) ON enrollments TO codename_api;
GRANT SELECT (issued_at) ON enrollments TO codename_signer;

-- +goose StatementBegin
CREATE FUNCTION enforce_enrollment_consumption() RETURNS trigger LANGUAGE plpgsql
SET search_path = codename, pg_catalog AS $$
BEGIN
    IF OLD.consumed_at IS NOT NULL OR NEW.consumed_at IS NULL OR OLD.revoked_at IS NOT NULL OR
       OLD.issued_at > clock_timestamp() OR OLD.expires_at <= clock_timestamp() OR
       OLD.phase <> 'Pending' THEN
        RAISE EXCEPTION 'enrollment token cannot be consumed' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION enforce_enrollment_consumption() FROM PUBLIC;
CREATE TRIGGER enforce_enrollment_consumption
    BEFORE UPDATE OF consumed_at ON enrollments
    FOR EACH ROW EXECUTE FUNCTION enforce_enrollment_consumption();

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP TRIGGER enforce_enrollment_consumption ON enrollments;
DROP FUNCTION enforce_enrollment_consumption();
REVOKE SELECT (issued_at) ON enrollments FROM codename_signer;
REVOKE UPDATE (revoked_at) ON enrollments FROM codename_api;
ALTER TABLE enrollments DROP COLUMN issued_at;
