-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE clusters ADD COLUMN decommissioned_at timestamptz;
REVOKE UPDATE ON clusters FROM codename_api;
GRANT UPDATE (org_id, id, name, distribution, generation, api_identity, created_at, updated_at, decommissioned_at)
    ON clusters TO codename_api;
GRANT SELECT (org_id, id, decommissioned_at) ON clusters TO codename_signer;
GRANT DELETE ON cluster_namespace_reservations TO codename_api;
CREATE POLICY release_decommissioned_namespace ON cluster_namespace_reservations AS RESTRICTIVE
    FOR DELETE TO codename_api USING (EXISTS (
        SELECT FROM clusters c WHERE (c.org_id, c.id) =
            (cluster_namespace_reservations.org_id, cluster_namespace_reservations.cluster_id)
          AND c.decommissioned_at IS NOT NULL
    ));

GRANT UPDATE (revoked_at) ON agents, agent_sealing_keys, agent_certificates TO codename_api;
GRANT SELECT (org_id, agent_id, enrollment_generation, key_id, retired_at, revoked_at) ON agent_sealing_keys TO codename_api;
GRANT SELECT (retired_at) ON agent_sealing_keys TO codename_recovery;
GRANT SELECT (org_id, operation_id, step_no, sequence_no, agent_id, delivery_key_id, delivery_secret_id,
              delivery_secret_version_id) ON step_signing_intents TO codename_api;
GRANT SELECT (org_id, operation_id, step_no, sequence_no) ON signed_envelopes TO codename_api;

-- +goose StatementBegin
CREATE FUNCTION keep_identity_revocation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'agent identity revocation cannot change' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION keep_identity_revocation() FROM PUBLIC;

CREATE TRIGGER agent_revocation_write_once BEFORE UPDATE OF revoked_at ON agents
    FOR EACH ROW EXECUTE FUNCTION codename.keep_identity_revocation();
CREATE TRIGGER sealing_key_revocation_write_once BEFORE UPDATE OF revoked_at ON agent_sealing_keys
    FOR EACH ROW EXECUTE FUNCTION codename.keep_identity_revocation();
CREATE TRIGGER agent_certificate_revocation_write_once BEFORE UPDATE OF revoked_at ON agent_certificates
    FOR EACH ROW EXECUTE FUNCTION codename.keep_identity_revocation();

-- +goose StatementBegin
CREATE FUNCTION keep_cluster_decommission() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.decommissioned_at IS NOT NULL AND NEW.decommissioned_at IS DISTINCT FROM OLD.decommissioned_at THEN
        RAISE EXCEPTION 'cluster decommission time cannot change' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION keep_cluster_decommission() FROM PUBLIC;
CREATE TRIGGER cluster_decommission_write_once BEFORE UPDATE OF decommissioned_at ON clusters
    FOR EACH ROW EXECUTE FUNCTION codename.keep_cluster_decommission();

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP TRIGGER cluster_decommission_write_once ON clusters;
DROP FUNCTION keep_cluster_decommission();
DROP TRIGGER agent_certificate_revocation_write_once ON agent_certificates;
DROP TRIGGER sealing_key_revocation_write_once ON agent_sealing_keys;
DROP TRIGGER agent_revocation_write_once ON agents;
DROP FUNCTION keep_identity_revocation();
REVOKE SELECT (org_id, operation_id, step_no, sequence_no) ON signed_envelopes FROM codename_api;
REVOKE SELECT (org_id, operation_id, step_no, sequence_no, agent_id, delivery_key_id, delivery_secret_id,
               delivery_secret_version_id) ON step_signing_intents FROM codename_api;
REVOKE SELECT (retired_at) ON agent_sealing_keys FROM codename_recovery;
REVOKE SELECT (org_id, agent_id, enrollment_generation, key_id, retired_at, revoked_at) ON agent_sealing_keys FROM codename_api;
REVOKE UPDATE (revoked_at) ON agents, agent_sealing_keys, agent_certificates FROM codename_api;
DROP POLICY release_decommissioned_namespace ON cluster_namespace_reservations;
REVOKE DELETE ON cluster_namespace_reservations FROM codename_api;
REVOKE SELECT (org_id, id, decommissioned_at) ON clusters FROM codename_signer;
REVOKE UPDATE (org_id, id, name, distribution, generation, api_identity, created_at, updated_at, decommissioned_at)
    ON clusters FROM codename_api;
GRANT UPDATE ON clusters TO codename_api;
ALTER TABLE clusters DROP COLUMN decommissioned_at;
