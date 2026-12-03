-- +goose Up
SET search_path = codename, pg_catalog;

CREATE INDEX audit_events_request ON audit_events (org_id, request_id);
CREATE INDEX audit_events_revoked ON audit_events (org_id, (safe_fields->>'credentialRef'), occurred_at DESC)
    WHERE action = 'authenticationFailure';
CREATE INDEX installation_audit_request ON installation_audit (installation_id, request_id);
CREATE INDEX installation_audit_summary ON installation_audit (installation_id, (safe_fields->>'summaryKey'), occurred_at DESC)
    WHERE action = 'authenticationFailure';

CREATE POLICY request_audit_writer ON installation_audit TO codename_migrator
    USING (installation_id = codename.local_installation())
    WITH CHECK (installation_id = codename.local_installation());

-- +goose StatementBegin
CREATE FUNCTION record_installation_request_audit(
    request_ref uuid, operation_name text, outcome text, fields jsonb,
    listener_name text, reason text, source_ip inet, credential_ref uuid
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    installation uuid := codename.local_installation();
    summary_key text;
    recorded_at timestamptz;
    source_ips jsonb;
    summary_id bigint;
    summary_fields jsonb;
BEGIN
    IF reason = '' THEN
        INSERT INTO codename.installation_audit (installation_id, request_id, action, decision, safe_fields)
        SELECT installation, request_ref, operation_name, outcome, fields
        WHERE NOT EXISTS (
            SELECT FROM codename.installation_audit
            WHERE installation_id = installation AND request_id = request_ref
        );
        RETURN;
    END IF;

    summary_key := coalesce(credential_ref::text, listener_name || '/' || reason);
    PERFORM pg_advisory_xact_lock(hashtextextended(installation::text || '/authentication/' || summary_key, 0));
    recorded_at := clock_timestamp();

    SELECT id, safe_fields INTO summary_id, summary_fields
    FROM codename.installation_audit
    WHERE installation_id = installation AND action = 'authenticationFailure'
      AND safe_fields->>'summaryKey' = summary_key
      AND occurred_at > recorded_at - CASE WHEN credential_ref IS NULL
                                           THEN interval '1 minute' ELSE interval '10 minutes' END
    ORDER BY occurred_at DESC LIMIT 1;

    IF FOUND THEN
        summary_fields := jsonb_set(summary_fields, '{count}', to_jsonb((summary_fields->>'count')::bigint + 1));
        source_ips := summary_fields->'sources';
        IF source_ip IS NOT NULL AND jsonb_array_length(source_ips) < 5 THEN
            summary_fields := jsonb_set(summary_fields, '{sources}', source_ips || to_jsonb(host(source_ip)));
        END IF;
        UPDATE codename.installation_audit SET safe_fields = summary_fields
        WHERE installation_id = installation AND id = summary_id;
        RETURN;
    END IF;

    fields := fields || jsonb_build_object('summaryKey', summary_key, 'reason', reason, 'count', 1);
    IF credential_ref IS NULL THEN
        fields := fields || jsonb_build_object('listener', listener_name, 'sources',
            CASE WHEN source_ip IS NULL THEN '[]'::jsonb ELSE jsonb_build_array(host(source_ip)) END);
    ELSE
        fields := fields || jsonb_build_object('credentialRef', credential_ref);
    END IF;
    INSERT INTO codename.installation_audit (installation_id, request_id, action, decision, safe_fields, occurred_at)
    VALUES (installation, request_ref, 'authenticationFailure', 'denied', fields, recorded_at);
END
$function$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION record_installation_request_audit(uuid, text, text, jsonb, text, text, inet, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION record_installation_request_audit(uuid, text, text, jsonb, text, text, inet, uuid) TO codename_api;

CREATE POLICY revoked_audit_writer ON audit_events TO codename_migrator
    USING (org_id = codename.tenant_org() AND action = 'authenticationFailure')
    WITH CHECK (org_id = codename.tenant_org() AND action = 'authenticationFailure');

-- +goose StatementBegin
CREATE FUNCTION summarize_revoked_organization_credential(request_ref uuid, credential_ref uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    org uuid := codename.tenant_org();
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(org::text || '/authentication/' || credential_ref::text, 0));
    WITH previous AS (
        SELECT id FROM codename.audit_events
        WHERE org_id = org AND action = 'authenticationFailure'
          AND safe_fields->>'credentialRef' = credential_ref::text
          AND occurred_at > clock_timestamp() - interval '10 minutes'
        ORDER BY occurred_at DESC LIMIT 1
    ), counted AS (
        UPDATE codename.audit_events SET safe_fields = jsonb_set(safe_fields, '{count}', to_jsonb((safe_fields->>'count')::bigint + 1))
        WHERE org_id = org AND id IN (SELECT id FROM previous)
        RETURNING id
    )
    INSERT INTO codename.audit_events (org_id, public_id, request_id, action, result, safe_fields, occurred_at)
    SELECT org, gen_random_uuid(), request_ref, 'authenticationFailure', 'denied',
        jsonb_build_object('code', 'E-AUTH-001', 'credentialRef', credential_ref::text, 'count', 1), clock_timestamp()
    WHERE NOT EXISTS (SELECT FROM counted);
END
$function$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION summarize_revoked_organization_credential(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION summarize_revoked_organization_credential(uuid, uuid) TO codename_api;

-- +goose Down
SET search_path = codename, pg_catalog;
DROP FUNCTION summarize_revoked_organization_credential(uuid, uuid);
DROP POLICY revoked_audit_writer ON audit_events;
DROP FUNCTION record_installation_request_audit(uuid, text, text, jsonb, text, text, inet, uuid);
DROP POLICY request_audit_writer ON installation_audit;
DROP INDEX installation_audit_summary;
DROP INDEX installation_audit_request;
DROP INDEX audit_events_revoked;
DROP INDEX audit_events_request;
