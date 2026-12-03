-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

CREATE TABLE registry_collection_claims (
    org_id uuid NOT NULL,
    registry_id uuid NOT NULL,
    digest sha256_digest NOT NULL,
    claimed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    deleted_at timestamptz,
    PRIMARY KEY (org_id, registry_id, digest),
    FOREIGN KEY (org_id, registry_id) REFERENCES registry_accounts (org_id, id)
);
ALTER TABLE registry_collection_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE registry_collection_claims FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON registry_collection_claims TO codename_api, codename_worker
    USING (org_id = codename.tenant_org()) WITH CHECK (org_id = codename.tenant_org());
GRANT SELECT ON registry_collection_claims TO codename_api, codename_worker, codename_backup;
GRANT INSERT (org_id, registry_id, digest), UPDATE (deleted_at) ON registry_collection_claims TO codename_worker;
CREATE POLICY release_collected_claim ON registry_collection_claims FOR ALL TO codename_migrator
    USING (org_id = codename.tenant_org() AND deleted_at IS NOT NULL);
GRANT DELETE ON artifact_submissions TO codename_worker;
CREATE POLICY delete_collected_artifacts ON artifact_submissions AS RESTRICTIVE FOR DELETE TO codename_worker
    USING (EXISTS (SELECT FROM codename.registry_collection_claims c
        WHERE (c.org_id, c.registry_id, c.digest) =
            (artifact_submissions.org_id, artifact_submissions.registry_id, artifact_submissions.digest)
        AND c.deleted_at IS NOT NULL));

CREATE INDEX artifact_registry_digest ON artifact_submissions (org_id, registry_id, digest);

-- +goose StatementBegin
CREATE FUNCTION lock_registry_digest(organization uuid, registry uuid, image_digest bytea)
RETURNS void LANGUAGE sql STRICT SECURITY INVOKER SET search_path = pg_catalog
AS $lock$
    SELECT pg_advisory_xact_lock(hashtextextended(
        'codename/registry/' || organization::text || '/' || registry::text || '/' || encode(image_digest, 'hex'), 0));
$lock$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION lock_registry_digest(uuid, uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lock_registry_digest(uuid, uuid, bytea) TO codename_api, codename_worker;

-- +goose StatementBegin
CREATE FUNCTION protect_registry_reference() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, codename
AS $protect$
DECLARE
    registry uuid;
    image_digest bytea;
BEGIN
    IF TG_TABLE_NAME = 'revision_artifacts' THEN
        SELECT a.registry_id, a.digest INTO registry, image_digest
        FROM artifact_submissions a WHERE (a.org_id, a.id) = (NEW.org_id, NEW.artifact_id);
        IF NOT FOUND THEN
            RAISE EXCEPTION 'artifact outside tenant scope' USING ERRCODE = '23503';
        END IF;
    ELSE
        registry := NEW.registry_id;
        image_digest := NEW.digest;
    END IF;
    PERFORM lock_registry_digest(NEW.org_id, registry, image_digest);
    IF EXISTS (SELECT FROM registry_collection_claims c
        WHERE (c.org_id, c.registry_id, c.digest) = (NEW.org_id, registry, image_digest)
        AND (c.deleted_at IS NULL OR TG_TABLE_NAME <> 'artifact_submissions' OR TG_OP <> 'INSERT')) THEN
        RAISE EXCEPTION 'manifest is reserved for collection' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$protect$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION protect_registry_reference() FROM PUBLIC;

CREATE TRIGGER artifact_collection_guard BEFORE INSERT OR UPDATE OF protected_until ON artifact_submissions
    FOR EACH ROW EXECUTE FUNCTION protect_registry_reference();
CREATE TRIGGER revision_collection_guard BEFORE INSERT ON revision_artifacts
    FOR EACH ROW EXECUTE FUNCTION protect_registry_reference();

-- +goose StatementBegin
CREATE FUNCTION release_collected_registry_claim() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, codename
AS $release$
BEGIN
    -- The BEFORE guard holds the same digest lock through this INSERT.
    DELETE FROM registry_collection_claims
    WHERE (org_id, registry_id, digest) = (NEW.org_id, NEW.registry_id, NEW.digest)
        AND deleted_at IS NOT NULL;
    RETURN NEW;
END;
$release$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION release_collected_registry_claim() FROM PUBLIC;
CREATE TRIGGER artifact_collection_republished AFTER INSERT ON artifact_submissions
    FOR EACH ROW EXECUTE FUNCTION release_collected_registry_claim();

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP TRIGGER artifact_collection_republished ON artifact_submissions;
DROP FUNCTION release_collected_registry_claim();
DROP POLICY delete_collected_artifacts ON artifact_submissions;
REVOKE DELETE ON artifact_submissions FROM codename_worker;
DROP TRIGGER revision_collection_guard ON revision_artifacts;
DROP TRIGGER artifact_collection_guard ON artifact_submissions;
DROP FUNCTION protect_registry_reference();
DROP FUNCTION lock_registry_digest(uuid, uuid, bytea);
DROP INDEX artifact_registry_digest;
DROP TABLE registry_collection_claims;
