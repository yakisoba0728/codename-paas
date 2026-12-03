-- +goose Up
SET LOCAL search_path TO codename, pg_catalog;

-- +goose StatementBegin
CREATE FUNCTION invalidate_backup_destination_probe() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    NEW.checked_at := NULL;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION invalidate_backup_destination_probe() FROM PUBLIC;

CREATE TRIGGER backup_destination_probe_fence BEFORE UPDATE ON backup_destinations
    FOR EACH ROW WHEN (
        (OLD.generation, OLD.endpoint, OLD.bucket, OLD.prefix, OLD.credential_version_id)
        IS DISTINCT FROM (NEW.generation, NEW.endpoint, NEW.bucket, NEW.prefix, NEW.credential_version_id)
    ) EXECUTE FUNCTION invalidate_backup_destination_probe();

-- +goose Down
SET LOCAL search_path TO codename, pg_catalog;
DROP TRIGGER backup_destination_probe_fence ON backup_destinations;
DROP FUNCTION invalidate_backup_destination_probe();
