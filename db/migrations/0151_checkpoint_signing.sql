-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE trust_keys DROP CONSTRAINT trust_keys_purpose_check;
ALTER TABLE trust_keys ADD CONSTRAINT trust_keys_purpose_check
    CHECK (purpose IN ('work-signing','node-ca','recovery','backup-signing','checkpoint-signing'));
CREATE UNIQUE INDEX checkpoint_signing_active ON trust_keys (installation_id)
    WHERE purpose='checkpoint-signing' AND revoked_at IS NULL;
GRANT UPDATE (revoked_at) ON trust_keys TO codename_recovery;
CREATE POLICY checkpoint_signing_revoke ON trust_keys AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (purpose='checkpoint-signing' AND revoked_at IS NULL)
    WITH CHECK (purpose='checkpoint-signing' AND revoked_at IS NOT NULL);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION recovery_checkpoint_subject_valid(kind text, subject text, installation uuid)
RETURNS boolean LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER SET search_path = pg_catalog
AS $subject_ref$
SELECT octet_length(subject) <= 256 AND CASE kind
    WHEN 'destination-moved' THEN subject ~ ('^installation/' || installation::text || '/destination/[0-9a-f]{64}$')
        AND split_part(subject, '/', 4) <> repeat('0', 64)
    WHEN 'checkpoint-key-delegated' THEN subject ~ ('^installation/' || installation::text || '/checkpoint-key/[0-9a-f]{64}$')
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
    CHECK (event_kind IN ('token-revoked','session-revoked','certificate-revoked','provider-revoked','account-disabled','account-deleted','role-removed','trust-advanced','destination-moved','checkpoint-key-delegated'));


CREATE TABLE provider_account_revocations (
    installation_id uuid NOT NULL REFERENCES installations (id),
    org_id uuid NOT NULL,
    account_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL,
    plan_id uuid,
    plan_digest sha256_digest,
    operation_id uuid,
    actor_id uuid,
    mfa_challenge_id uuid UNIQUE REFERENCES mfa_consumptions(challenge_id),
    replay_sequence seq_no,
    PRIMARY KEY (installation_id, org_id, account_id),
    FOREIGN KEY (installation_id, org_id) REFERENCES organizations (installation_id, id),
    FOREIGN KEY (installation_id, replay_sequence)
        REFERENCES recovery_checkpoint_entries (installation_id, sequence) DEFERRABLE INITIALLY DEFERRED,
    CHECK (
        (replay_sequence IS NULL AND plan_id IS NOT NULL AND plan_digest IS NOT NULL
            AND operation_id IS NOT NULL AND actor_id IS NOT NULL AND mfa_challenge_id IS NOT NULL)
        OR
        (replay_sequence > 0 AND replay_sequence IS NOT NULL AND plan_id IS NULL AND plan_digest IS NULL
            AND operation_id IS NULL AND actor_id IS NULL AND mfa_challenge_id IS NULL)
    )
);
ALTER TABLE provider_account_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE provider_account_revocations FORCE ROW LEVEL SECURITY;
CREATE POLICY revocation_read ON provider_account_revocations FOR SELECT
    TO codename_api, codename_worker, codename_signer, codename_recovery USING (installation_id = codename.local_installation() AND org_id = codename.tenant_org());
CREATE POLICY approved_revocation ON provider_account_revocations FOR INSERT TO codename_api
    WITH CHECK (installation_id = codename.local_installation() AND org_id = codename.tenant_org() AND replay_sequence IS NULL);
CREATE POLICY recovered_revocation ON provider_account_revocations FOR INSERT TO codename_recovery
    WITH CHECK (installation_id = codename.local_installation() AND org_id = codename.tenant_org() AND replay_sequence IS NOT NULL);
GRANT SELECT ON provider_account_revocations TO codename_api, codename_signer;
GRANT SELECT (installation_id, org_id, account_id) ON provider_account_revocations TO codename_worker;
GRANT SELECT (installation_id, org_id, account_id, replay_sequence) ON provider_account_revocations TO codename_recovery;
GRANT INSERT (installation_id, org_id, account_id, occurred_at, plan_id, plan_digest, operation_id, actor_id, mfa_challenge_id)
    ON provider_account_revocations TO codename_api;
GRANT INSERT (installation_id, org_id, account_id, occurred_at, replay_sequence) ON provider_account_revocations TO codename_recovery;

CREATE TABLE user_account_deletions (
    installation_id uuid NOT NULL REFERENCES installations (id),
    user_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL,
    plan_id uuid,
    plan_digest sha256_digest,
    operation_id uuid,
    actor_id uuid,
    mfa_challenge_id uuid UNIQUE REFERENCES mfa_consumptions(challenge_id),
    replay_sequence seq_no,
    PRIMARY KEY (installation_id, user_id),
    FOREIGN KEY (installation_id, replay_sequence)
        REFERENCES recovery_checkpoint_entries (installation_id, sequence) DEFERRABLE INITIALLY DEFERRED,
    CHECK (
        (replay_sequence IS NULL AND plan_id IS NOT NULL AND plan_digest IS NOT NULL
            AND operation_id IS NOT NULL AND actor_id IS NOT NULL AND mfa_challenge_id IS NOT NULL)
        OR
        (replay_sequence > 0 AND replay_sequence IS NOT NULL AND plan_id IS NULL AND plan_digest IS NULL
            AND operation_id IS NULL AND actor_id IS NULL AND mfa_challenge_id IS NULL)
    )
);
ALTER TABLE user_account_deletions ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_account_deletions FORCE ROW LEVEL SECURITY;
CREATE POLICY revocation_read ON user_account_deletions FOR SELECT
    TO codename_api, codename_worker, codename_signer, codename_recovery USING (installation_id = codename.local_installation());
CREATE POLICY approved_revocation ON user_account_deletions FOR INSERT TO codename_api
    WITH CHECK (installation_id = codename.local_installation() AND replay_sequence IS NULL);
CREATE POLICY recovered_revocation ON user_account_deletions FOR INSERT TO codename_recovery
    WITH CHECK (installation_id = codename.local_installation() AND replay_sequence IS NOT NULL);
GRANT SELECT ON user_account_deletions TO codename_api, codename_signer;
GRANT SELECT (installation_id, user_id) ON user_account_deletions TO codename_worker;
GRANT SELECT (installation_id, user_id, replay_sequence) ON user_account_deletions TO codename_recovery;
GRANT INSERT (installation_id, user_id, occurred_at, plan_id, plan_digest, operation_id, actor_id, mfa_challenge_id)
    ON user_account_deletions TO codename_api;
GRANT INSERT (installation_id, user_id, occurred_at, replay_sequence) ON user_account_deletions TO codename_recovery;

CREATE POLICY permanently_revoked_provider_use ON provider_accounts AS RESTRICTIVE FOR SELECT TO codename_worker
    USING (NOT EXISTS (SELECT FROM provider_account_revocations r
        WHERE r.installation_id=codename.local_installation() AND (r.org_id,r.account_id)=(provider_accounts.org_id,provider_accounts.id)));
CREATE POLICY permanently_revoked_provider_activation ON provider_accounts AS RESTRICTIVE FOR UPDATE TO codename_api,codename_worker,codename_recovery
    USING (true) WITH CHECK (NOT active OR NOT EXISTS (SELECT FROM provider_account_revocations r
        WHERE r.installation_id=codename.local_installation() AND (r.org_id,r.account_id)=(provider_accounts.org_id,provider_accounts.id)));
CREATE POLICY permanently_deleted_user_update ON users AS RESTRICTIVE FOR UPDATE TO codename_api,codename_recovery
    USING (true) WITH CHECK (disabled_at IS NOT NULL OR NOT EXISTS (SELECT FROM user_account_deletions d
        WHERE (d.installation_id,d.user_id)=(users.installation_id,users.id)));

CREATE TABLE checkpoint_revocation_sources (
    installation_id uuid NOT NULL REFERENCES installations(id),
    sequence bigint GENERATED ALWAYS AS IDENTITY,
    subject_ref text NOT NULL,
    event_kind text NOT NULL CHECK (event_kind IN ('token-revoked','session-revoked',
        'certificate-revoked','provider-revoked','account-disabled','account-deleted','role-removed')),
    occurred_at timestamptz NOT NULL,
    PRIMARY KEY (installation_id, sequence),
    UNIQUE (installation_id, event_kind, subject_ref, occurred_at),
    CHECK (recovery_checkpoint_subject_valid(event_kind, subject_ref, installation_id))
);
ALTER TABLE checkpoint_revocation_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE checkpoint_revocation_sources FORCE ROW LEVEL SECURITY;
CREATE POLICY installation_read ON checkpoint_revocation_sources FOR SELECT TO codename_signer
    USING (installation_id=codename.local_installation());
CREATE POLICY installation_insert ON checkpoint_revocation_sources FOR INSERT TO codename_api,codename_recovery
    WITH CHECK (installation_id=codename.local_installation());
GRANT SELECT ON checkpoint_revocation_sources TO codename_signer;

CREATE TABLE checkpoint_signer_progress (
    installation_id uuid PRIMARY KEY REFERENCES installations(id),
    sequence bigint NOT NULL CHECK (sequence > 0),
    FOREIGN KEY (installation_id, sequence) REFERENCES checkpoint_revocation_sources(installation_id, sequence)
);
ALTER TABLE checkpoint_signer_progress ENABLE ROW LEVEL SECURITY;
ALTER TABLE checkpoint_signer_progress FORCE ROW LEVEL SECURITY;
CREATE POLICY installation_progress ON checkpoint_signer_progress TO codename_signer
    USING (installation_id=codename.local_installation()) WITH CHECK (installation_id=codename.local_installation());
GRANT SELECT, INSERT ON checkpoint_signer_progress TO codename_signer;
GRANT UPDATE (sequence) ON checkpoint_signer_progress TO codename_signer;
GRANT INSERT (installation_id, subject_ref, event_kind, occurred_at) ON checkpoint_revocation_sources TO codename_api,codename_recovery;
GRANT EXECUTE ON FUNCTION recovery_checkpoint_subject_valid(text,text,uuid) TO codename_api;
GRANT USAGE ON SEQUENCE checkpoint_revocation_sources_sequence_seq TO codename_api,codename_recovery;

GRANT SELECT (org_id, project_id, user_id, revoked_at) ON project_grants TO codename_signer;
GRANT SELECT (installation_id) ON users TO codename_signer;
GRANT SELECT (credential_generation), UPDATE (credential_generation) ON users TO codename_recovery;
GRANT SELECT (org_id, id, active) ON provider_accounts TO codename_signer;
GRANT SELECT (org_id, plan_id, operation_id, subject_actor, action, result) ON audit_events TO codename_signer;
CREATE POLICY checkpoint_approval_audit ON audit_events AS RESTRICTIVE FOR INSERT TO codename_worker,codename_signer,codename_recovery
    WITH CHECK (action NOT IN ('provider-account.revoked','user-account.deleted'));
CREATE POLICY owner_user_delete_review ON users FOR SELECT TO codename_api
    USING (installation_id=codename.local_installation() AND EXISTS (
        SELECT FROM installation_owners own JOIN memberships m ON own.org_id=m.org_id
        WHERE own.installation_id=users.installation_id AND own.org_id=codename.tenant_org()
            AND m.user_id=users.id));

-- +goose StatementBegin
CREATE FUNCTION capture_checkpoint_revocation() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog AS $$
DECLARE
    installation uuid := codename.local_installation();
    stamp timestamptz;
    event text;
    subject text;
BEGIN
    IF current_user NOT IN ('codename_api','codename_recovery') OR
        (current_user='codename_recovery' AND current_setting('app.checkpoint_replay',true)='on') THEN
        RETURN NEW;
    END IF;
    CASE TG_TABLE_NAME
    WHEN 'users' THEN
        IF NEW.disabled_at IS NULL OR (TG_OP='UPDATE' AND OLD.disabled_at IS NOT NULL) THEN RETURN NEW; END IF;
        installation := NEW.installation_id;
        stamp := NEW.disabled_at;
        event := 'account-disabled';
        subject := 'user/' || NEW.id;
    WHEN 'provider_account_revocations' THEN
        IF NEW.replay_sequence IS NOT NULL THEN RETURN NEW; END IF;
        stamp := NEW.occurred_at;
        event := 'provider-revoked';
        subject := 'org/' || NEW.org_id || '/provider/' || NEW.account_id;
    WHEN 'user_account_deletions' THEN
        IF NEW.replay_sequence IS NOT NULL THEN RETURN NEW; END IF;
        stamp := NEW.occurred_at;
        event := 'account-deleted';
        subject := 'user/' || NEW.user_id;
    ELSE
        IF NEW.revoked_at IS NULL OR (TG_OP='UPDATE' AND OLD.revoked_at IS NOT NULL) THEN RETURN NEW; END IF;
        stamp := NEW.revoked_at;
        CASE TG_TABLE_NAME
        WHEN 'agents' THEN
            event := 'certificate-revoked';
            subject := 'org/' || NEW.org_id || '/node/' || NEW.id;
        WHEN 'agent_certificates' THEN
            event := 'certificate-revoked';
            subject := 'org/' || NEW.org_id || '/node/' || NEW.agent_id || '/cert/' || encode(NEW.serial,'hex');
        WHEN 'human_sessions' THEN
            event := 'session-revoked';
            subject := 'user/' || NEW.user_id || '/session/' || NEW.id;
        WHEN 'api_tokens' THEN
            event := 'token-revoked';
            subject := 'org/' || NEW.org_id || '/token/' || NEW.id;
        WHEN 'memberships' THEN
            event := 'role-removed';
            subject := 'org/' || NEW.org_id || '/member/' || NEW.user_id;
        WHEN 'project_grants' THEN
            event := 'role-removed';
            subject := 'org/' || NEW.org_id || '/project/' || NEW.project_id || '/grant/' || NEW.user_id;
        END CASE;
    END CASE;
    IF installation IS NULL THEN
        RAISE EXCEPTION 'checkpoint revocation has no installation' USING ERRCODE='23514';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('codename.checkpoint-ingress:' || installation,0));
    INSERT INTO codename.checkpoint_revocation_sources(installation_id,subject_ref,event_kind,occurred_at)
        VALUES (installation,subject,event,stamp);
    RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION capture_checkpoint_revocation() FROM PUBLIC;

CREATE TRIGGER capture_node_revocation AFTER UPDATE OF revoked_at ON agents
    FOR EACH ROW EXECUTE FUNCTION capture_checkpoint_revocation();
CREATE TRIGGER capture_certificate_revocation AFTER UPDATE OF revoked_at ON agent_certificates
    FOR EACH ROW EXECUTE FUNCTION capture_checkpoint_revocation();
CREATE TRIGGER capture_session_revocation AFTER UPDATE OF revoked_at ON human_sessions
    FOR EACH ROW EXECUTE FUNCTION capture_checkpoint_revocation();
CREATE TRIGGER capture_token_revocation AFTER UPDATE OF revoked_at ON api_tokens
    FOR EACH ROW EXECUTE FUNCTION capture_checkpoint_revocation();
CREATE TRIGGER capture_membership_revocation AFTER UPDATE OF revoked_at ON memberships
    FOR EACH ROW EXECUTE FUNCTION capture_checkpoint_revocation();
CREATE TRIGGER capture_project_revocation AFTER UPDATE OF revoked_at ON project_grants
    FOR EACH ROW EXECUTE FUNCTION capture_checkpoint_revocation();
CREATE TRIGGER capture_disabled_account AFTER UPDATE OF disabled_at ON users
    FOR EACH ROW EXECUTE FUNCTION capture_checkpoint_revocation();
CREATE TRIGGER capture_provider_revocation AFTER INSERT ON provider_account_revocations
    FOR EACH ROW EXECUTE FUNCTION capture_checkpoint_revocation();
CREATE TRIGGER capture_deleted_account AFTER INSERT ON user_account_deletions
    FOR EACH ROW EXECUTE FUNCTION capture_checkpoint_revocation();

-- +goose Down
SET LOCAL search_path=codename, pg_catalog;

DROP TRIGGER capture_deleted_account ON user_account_deletions;
DROP TRIGGER capture_provider_revocation ON provider_account_revocations;
DROP TRIGGER capture_disabled_account ON users;
DROP TRIGGER capture_project_revocation ON project_grants;
DROP TRIGGER capture_membership_revocation ON memberships;
DROP TRIGGER capture_token_revocation ON api_tokens;
DROP TRIGGER capture_session_revocation ON human_sessions;
DROP TRIGGER capture_certificate_revocation ON agent_certificates;
DROP TRIGGER capture_node_revocation ON agents;
DROP FUNCTION capture_checkpoint_revocation();
DROP POLICY owner_user_delete_review ON users;
DROP POLICY checkpoint_approval_audit ON audit_events;
REVOKE SELECT (org_id, plan_id, operation_id, subject_actor, action, result) ON audit_events FROM codename_signer;
REVOKE SELECT (org_id, id, active) ON provider_accounts FROM codename_signer;
REVOKE SELECT (credential_generation), UPDATE (credential_generation) ON users FROM codename_recovery;
REVOKE SELECT (installation_id) ON users FROM codename_signer;
REVOKE SELECT (org_id, project_id, user_id, revoked_at) ON project_grants FROM codename_signer;
DROP TABLE checkpoint_signer_progress;
DROP TABLE checkpoint_revocation_sources;
REVOKE EXECUTE ON FUNCTION recovery_checkpoint_subject_valid(text,text,uuid) FROM codename_api;
DROP POLICY permanently_deleted_user_update ON users;
DROP POLICY permanently_revoked_provider_activation ON provider_accounts;
DROP POLICY permanently_revoked_provider_use ON provider_accounts;
DROP TABLE user_account_deletions;
DROP TABLE provider_account_revocations;
DROP POLICY checkpoint_signing_revoke ON trust_keys;
REVOKE UPDATE (revoked_at) ON trust_keys FROM codename_recovery;
DROP INDEX checkpoint_signing_active;
ALTER TABLE trust_keys DROP CONSTRAINT trust_keys_purpose_check;
ALTER TABLE trust_keys ADD CONSTRAINT trust_keys_purpose_check
    CHECK (purpose IN ('work-signing','node-ca','recovery','backup-signing'));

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

