-- +goose Up
SET LOCAL search_path TO codename, pg_catalog;

ALTER TABLE backup_policies
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE volume_claims
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();

-- +goose StatementBegin
CREATE FUNCTION mark_backup_resource_updated() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    NEW.updated_at := statement_timestamp();
    RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION mark_backup_resource_updated() FROM PUBLIC;

CREATE TRIGGER backup_policy_updated BEFORE UPDATE ON backup_policies
    FOR EACH ROW WHEN (OLD IS DISTINCT FROM NEW) EXECUTE FUNCTION mark_backup_resource_updated();
CREATE TRIGGER volume_claim_updated BEFORE UPDATE ON volume_claims
    FOR EACH ROW WHEN (OLD IS DISTINCT FROM NEW) EXECUTE FUNCTION mark_backup_resource_updated();

-- +goose Down
SET LOCAL search_path TO codename, pg_catalog;
DROP TRIGGER volume_claim_updated ON volume_claims;
DROP TRIGGER backup_policy_updated ON backup_policies;
DROP FUNCTION mark_backup_resource_updated();
ALTER TABLE volume_claims DROP COLUMN updated_at, DROP COLUMN created_at;
ALTER TABLE backup_policies DROP COLUMN updated_at, DROP COLUMN created_at;
