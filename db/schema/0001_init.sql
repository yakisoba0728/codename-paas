-- +goose Up
-- 배치의 migrator가 SET ROLE codename_migrator 후 실행한다.
CREATE SCHEMA codename AUTHORIZATION codename_migrator;
REVOKE ALL ON SCHEMA codename FROM PUBLIC;
GRANT USAGE ON SCHEMA codename TO codename_gateway, codename_api, codename_worker, codename_signer, codename_recovery;
GRANT USAGE ON SCHEMA codename, codename_queue, codename_migrations TO codename_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA codename, codename_queue, codename_migrations
    GRANT SELECT ON TABLES TO codename_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA codename, codename_queue, codename_migrations
    GRANT SELECT ON SEQUENCES TO codename_backup;
SET LOCAL search_path = codename, pg_catalog;

CREATE DOMAIN seq_no AS bigint CHECK (VALUE >= 0);
CREATE DOMAIN generation_no AS bigint CHECK (VALUE > 0);
CREATE DOMAIN sha256_digest AS bytea CHECK (octet_length(VALUE) = 32);
CREATE DOMAIN dns_label AS text CHECK (VALUE ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$');
CREATE DOMAIN fqdn AS text CHECK (
    length(VALUE) <= 253 AND VALUE ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
);
CREATE TYPE risk AS ENUM ('read', 'safe', 'change', 'sensitive', 'destructive');
CREATE TYPE agent_role AS ENUM ('workload', 'edge', 'builder', 'cluster-connector');
CREATE TYPE runtime_kind AS ENUM ('docker', 'kubernetes');
CREATE TYPE plan_phase AS ENUM ('Planned', 'AwaitingApproval', 'Ready', 'Applied', 'Expired', 'Stale', 'Denied', 'Superseded');
CREATE TYPE approval_phase AS ENUM ('Pending', 'Approved', 'Denied', 'Expired', 'Consumed');
CREATE TYPE operation_phase AS ENUM (
    'Queued', 'Resolve', 'Build', 'Publish', 'Prepare', 'Verify', 'Shift', 'Drain',
    'RetryWait', 'Cancelling', 'Succeeded', 'Failed', 'Cancelled', 'Held', 'PartiallyApplied'
);

CREATE TABLE installations (
    id uuid PRIMARY KEY,
    singleton boolean NOT NULL DEFAULT true UNIQUE CHECK (singleton),
    access_profile text NOT NULL CHECK (access_profile IN ('local', 'tailscale', 'lan', 'public')),
    isolation_profile text NOT NULL CHECK (isolation_profile IN ('evaluation', 'standard')),
    management_origin text NOT NULL,
    bootstrapped_at timestamptz,
    trust_generation generation_no NOT NULL DEFAULT 1,
    policy_generation generation_no NOT NULL DEFAULT 1,
    revocation_sequence seq_no NOT NULL DEFAULT 0,
    issuance_locked boolean NOT NULL DEFAULT true,
    issuance_lock_reason text CHECK (issuance_lock_reason = 'cp-history-regressed'),
    open_tailnet_accepted boolean NOT NULL DEFAULT false,
    auto_return_grace_days integer NOT NULL DEFAULT 0 CHECK (auto_return_grace_days BETWEEN 0 AND 30),
    restore_locked boolean NOT NULL DEFAULT false,
    upgrade_failed_locked boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (issuance_lock_reason IS NULL OR issuance_locked)
);

CREATE TABLE trust_checkpoints (
    installation_id uuid NOT NULL REFERENCES installations (id),
    trust_generation generation_no NOT NULL,
    revocation_sequence seq_no NOT NULL,
    checkpoint_digest sha256_digest NOT NULL,
    recovery_proof bytea NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (installation_id, trust_generation, revocation_sequence)
);

CREATE TABLE trust_keys (
    installation_id uuid NOT NULL REFERENCES installations (id),
    key_id text NOT NULL CHECK (length(key_id) BETWEEN 1 AND 128),
    purpose text NOT NULL CHECK (purpose IN ('work-signing', 'node-ca', 'recovery', 'backup-signing')),
    trust_generation generation_no NOT NULL,
    public_key bytea NOT NULL,
    not_before timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > not_before),
    revoked_at timestamptz,
    PRIMARY KEY (installation_id, key_id)
);

CREATE TABLE users (
    id uuid PRIMARY KEY,
    installation_id uuid NOT NULL REFERENCES installations (id),
    account_name text NOT NULL CHECK (length(account_name) BETWEEN 1 AND 254),
    password_phc text NOT NULL CHECK (password_phc LIKE '$argon2id$%'),
    mfa_ciphertext bytea NOT NULL,
    credential_generation generation_no NOT NULL DEFAULT 1,
    last_totp_step seq_no,
    disabled_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (installation_id, account_name)
);

CREATE TABLE authentication_summary_runs (
    installation_id uuid PRIMARY KEY REFERENCES installations (id) ON DELETE CASCADE,
    run_id uuid NOT NULL,
    started_at timestamptz NOT NULL
);

CREATE TABLE bootstrap_tokens (
    installation_id uuid NOT NULL REFERENCES installations (id),
    token_mac sha256_digest NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (installation_id, token_mac)
);

CREATE TABLE mfa_challenges (
    id uuid PRIMARY KEY,
    installation_id uuid NOT NULL REFERENCES installations (id),
    user_id uuid REFERENCES users (id),
    purpose text NOT NULL CHECK (purpose IN ('setup', 'login')),
    challenge_mac sha256_digest NOT NULL UNIQUE,
    pending_ciphertext bytea,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    credential_generation generation_no,
    trust_generation generation_no,
    bootstrap_token_mac sha256_digest,
    FOREIGN KEY (installation_id, bootstrap_token_mac)
        REFERENCES bootstrap_tokens (installation_id, token_mac),
    CHECK ((purpose = 'setup' AND user_id IS NULL AND pending_ciphertext IS NOT NULL)
        OR (purpose = 'login' AND user_id IS NOT NULL AND pending_ciphertext IS NULL))
);

CREATE TABLE recovery_codes (
    user_id uuid NOT NULL REFERENCES users (id),
    code_mac sha256_digest NOT NULL,
    consumed_at timestamptz,
    PRIMARY KEY (user_id, code_mac)
);

CREATE TABLE human_sessions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (id),
    session_mac sha256_digest NOT NULL UNIQUE,
    credential_generation generation_no NOT NULL,
    trust_generation generation_no NOT NULL,
    authenticated_at timestamptz NOT NULL,
    recent_mfa_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > authenticated_at),
    revoked_at timestamptz,
    UNIQUE (id, user_id)
);
CREATE INDEX human_sessions_by_user ON human_sessions (user_id, expires_at);
CREATE TABLE step_up_challenges (
    id uuid PRIMARY KEY,
    session_id uuid NOT NULL REFERENCES human_sessions (id),
    operation_id text NOT NULL,
    request_digest sha256_digest NOT NULL,
    challenge_expires_at timestamptz NOT NULL,
    verified_at timestamptz,
    proof_mac sha256_digest UNIQUE,
    proof_expires_at timestamptz,
    UNIQUE (id, session_id),
    CHECK ((verified_at IS NULL) = (proof_mac IS NULL)),
    CHECK ((proof_mac IS NULL) = (proof_expires_at IS NULL))
);
CREATE INDEX step_up_by_session ON step_up_challenges (session_id, challenge_expires_at);
CREATE TABLE mfa_consumptions (
    challenge_id uuid PRIMARY KEY,
    session_id uuid NOT NULL,
    consumed_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (challenge_id, session_id) REFERENCES step_up_challenges (id, session_id)
);

CREATE TABLE organizations (
    id uuid PRIMARY KEY,
    installation_id uuid NOT NULL REFERENCES installations (id),
    name dns_label NOT NULL,
    generation generation_no NOT NULL DEFAULT 1,
    policy_generation generation_no NOT NULL DEFAULT 1,
    ai_write_disabled boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    operation_acceptance_sequence seq_no NOT NULL DEFAULT 0,
    UNIQUE (installation_id, name),
    UNIQUE (installation_id, id)
);

-- +goose StatementBegin
CREATE FUNCTION codename.keep_bootstrap_token_revocation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'bootstrap token revocation cannot change' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION codename.keep_bootstrap_token_revocation() FROM PUBLIC;

CREATE TRIGGER bootstrap_token_revocation_write_once
    BEFORE UPDATE OF revoked_at ON codename.bootstrap_tokens
    FOR EACH ROW EXECUTE FUNCTION codename.keep_bootstrap_token_revocation();

CREATE TABLE installation_owners (
    installation_id uuid PRIMARY KEY REFERENCES installations (id),
    org_id uuid NOT NULL UNIQUE,
    FOREIGN KEY (installation_id, org_id) REFERENCES organizations (installation_id, id)
);

CREATE TABLE memberships (
    org_id uuid NOT NULL REFERENCES organizations (id),
    user_id uuid NOT NULL REFERENCES users (id),
    role text NOT NULL CHECK (role IN ('admin')),
    revoked_at timestamptz,
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE projects (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    name dns_label NOT NULL,
    generation generation_no NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name)
);

CREATE TABLE environments (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    name dns_label NOT NULL,
    protected boolean NOT NULL DEFAULT true,
    mutable_keys text[] NOT NULL DEFAULT '{}' CHECK (cardinality(mutable_keys) <= 128),
    confirmation_risks risk[] NOT NULL DEFAULT '{}'
        CHECK (confirmation_risks <@ ARRAY['sensitive', 'destructive']::risk[]),
    generation generation_no NOT NULL DEFAULT 1,
    policy_generation generation_no NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, project_id, id),
    UNIQUE (org_id, project_id, name),
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id)
);

CREATE TABLE project_grants (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    user_id uuid NOT NULL,
    access text NOT NULL CHECK (access IN ('read', 'deploy', 'manage')),
    revoked_at timestamptz,
    PRIMARY KEY (org_id, project_id, user_id),
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id),
    FOREIGN KEY (org_id, user_id) REFERENCES memberships (org_id, user_id)
);

CREATE TABLE servers (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    name dns_label NOT NULL,
    roles agent_role[] NOT NULL CHECK (cardinality(roles) BETWEEN 1 AND 4 AND array_position(roles, NULL) IS NULL),
    network_provider text NOT NULL CHECK (network_provider IN ('byo', 'tailscale')),
    private_address inet,
    region dns_label,
    labels jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(labels) = 'object'),
    generation generation_no NOT NULL DEFAULT 1,
    isolation_degraded boolean NOT NULL DEFAULT false,
    last_seen_at timestamptz,
    decommissioned_at timestamptz,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name)
);

CREATE TABLE clusters (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    name dns_label NOT NULL,
    distribution text NOT NULL CHECK (distribution IN ('k3s', 'kubernetes')),
    generation generation_no NOT NULL DEFAULT 1,
    api_identity sha256_digest,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name)
);

CREATE TABLE cluster_bindings (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    cluster_id uuid NOT NULL,
    namespace dns_label NOT NULL,
    gateway_namespace dns_label NOT NULL,
    gateway_name dns_label NOT NULL,
    admission_evidence jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(admission_evidence) = 'object'),
    verified_at timestamptz,
    PRIMARY KEY (org_id, environment_id, cluster_id),
    UNIQUE (org_id, cluster_id, namespace),
    UNIQUE (org_id, cluster_id, namespace, environment_id),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id),
    FOREIGN KEY (org_id, cluster_id) REFERENCES clusters (org_id, id)
);

CREATE TABLE cluster_namespace_reservations (
    cluster_identity sha256_digest NOT NULL,
    namespace dns_label NOT NULL,
    org_id uuid NOT NULL,
    cluster_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    PRIMARY KEY (cluster_identity, namespace),
    FOREIGN KEY (org_id, cluster_id, namespace, environment_id)
        REFERENCES cluster_bindings (org_id, cluster_id, namespace, environment_id)
);

CREATE TABLE targets (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    runtime runtime_kind NOT NULL,
    server_id uuid,
    cluster_id uuid,
    generation generation_no NOT NULL DEFAULT 1,
    capabilities jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(capabilities) = 'object'),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, id, runtime),
    UNIQUE (org_id, server_id),
    UNIQUE (org_id, id, server_id),
    UNIQUE (org_id, cluster_id),
    FOREIGN KEY (org_id, server_id) REFERENCES servers (org_id, id),
    FOREIGN KEY (org_id, cluster_id) REFERENCES clusters (org_id, id),
    CHECK ((runtime = 'docker' AND server_id IS NOT NULL AND cluster_id IS NULL)
        OR (runtime = 'kubernetes' AND server_id IS NULL AND cluster_id IS NOT NULL))
);

CREATE TABLE agents (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    target_id uuid NOT NULL,
    approved_roles agent_role[] NOT NULL CHECK (cardinality(approved_roles) BETWEEN 1 AND 4 AND array_position(approved_roles, NULL) IS NULL),
    public_key_fingerprint sha256_digest NOT NULL,
    delivery_public_key bytea NOT NULL CHECK (octet_length(delivery_public_key) = 32),
    enrollment_generation generation_no NOT NULL,
    trust_generation generation_no NOT NULL,
    approved_at timestamptz,
    revoked_at timestamptz,
    last_seen_at timestamptz,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, id, target_id),
    UNIQUE (org_id, target_id, public_key_fingerprint),
    FOREIGN KEY (org_id, target_id) REFERENCES targets (org_id, id)
);

CREATE TABLE agent_sealing_keys (
    org_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    enrollment_generation generation_no NOT NULL,
    key_id sha256_digest NOT NULL,
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    bound_at timestamptz NOT NULL DEFAULT now(),
    retired_at timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (org_id, agent_id, enrollment_generation, key_id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id),
    CHECK (key_id = sha256(public_key)),
    CHECK (retired_at IS NULL OR retired_at >= bound_at),
    CHECK (revoked_at IS NULL OR revoked_at >= bound_at)
);
CREATE UNIQUE INDEX agent_sealing_keys_current
    ON agent_sealing_keys (org_id, agent_id) WHERE retired_at IS NULL AND revoked_at IS NULL;

CREATE TABLE enrollments (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    target_id uuid NOT NULL,
    agent_id uuid,
    requested_roles agent_role[] NOT NULL CHECK (cardinality(requested_roles) BETWEEN 1 AND 4),
    token_mac sha256_digest NOT NULL,
    consumed_at timestamptz,
    csr_fingerprint sha256_digest,
    csr_der bytea CHECK (octet_length(csr_der) <= 8192),
    delivery_public_key bytea CHECK (octet_length(delivery_public_key) = 32),
    poll_challenge_mac sha256_digest,
    revoked_at timestamptz,
    request_approved_by uuid,
    request_approved_at timestamptz,
    generation generation_no NOT NULL DEFAULT 1,
    trust_generation generation_no NOT NULL,
    expires_at timestamptz NOT NULL,
    phase text NOT NULL CHECK (phase IN ('Pending', 'Approved', 'Denied', 'Expired')),
    CHECK (phase <> 'Approved' OR (request_approved_by IS NOT NULL AND request_approved_at IS NOT NULL)),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, token_mac),
    FOREIGN KEY (org_id, target_id) REFERENCES targets (org_id, id),
    FOREIGN KEY (org_id, agent_id, target_id) REFERENCES agents (org_id, id, target_id),
    FOREIGN KEY (org_id, request_approved_by) REFERENCES memberships (org_id, user_id),
    CHECK ((request_approved_at IS NULL) = (request_approved_by IS NULL))
);

CREATE TABLE agent_return_challenges (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    agent_id uuid NOT NULL,
    nonce_mac sha256_digest NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    completed_key_id sha256_digest,
    completed_enrollment_generation generation_no,
    result_certificate_serial bytea,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id),
    FOREIGN KEY (org_id, agent_id, completed_enrollment_generation, completed_key_id)
        REFERENCES agent_sealing_keys (org_id, agent_id, enrollment_generation, key_id),
    CHECK ((completed_key_id IS NULL) = (completed_enrollment_generation IS NULL)),
    CHECK (completed_key_id IS NULL OR consumed_at IS NOT NULL),
    CHECK (result_certificate_serial IS NULL OR completed_key_id IS NOT NULL)
);

CREATE TABLE agent_certificates (
    org_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    serial bytea NOT NULL CHECK (octet_length(serial) BETWEEN 1 AND 20),
    trust_generation generation_no NOT NULL,
    enrollment_generation generation_no NOT NULL,
    certificate_chain_der bytea NOT NULL CHECK (octet_length(certificate_chain_der) BETWEEN 1 AND 16384),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > issued_at),
    revoked_at timestamptz,
    PRIMARY KEY (org_id, serial),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id)
);
CREATE INDEX agent_certificates_by_agent ON agent_certificates (org_id, agent_id, expires_at);
ALTER TABLE agent_certificates ADD UNIQUE (org_id, agent_id, serial);
ALTER TABLE agent_return_challenges ADD FOREIGN KEY (org_id, agent_id, result_certificate_serial)
    REFERENCES agent_certificates (org_id, agent_id, serial);

CREATE TABLE revocations (
    org_id uuid NOT NULL REFERENCES organizations (id),
    sequence seq_no NOT NULL,
    subject_type text NOT NULL CHECK (subject_type IN ('agent', 'certificate', 'token', 'policy', 'session', 'membership', 'user')),
    subject_id uuid NOT NULL,
    trust_generation generation_no NOT NULL,
    proof_digest sha256_digest NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, sequence)
);

CREATE TABLE agent_progress_checkpoints (
    org_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    enrollment_generation generation_no NOT NULL,
    trust_generation generation_no NOT NULL,
    journal_instance uuid NOT NULL,
    counter seq_no NOT NULL,
    journal_digest sha256_digest NOT NULL,
    active_session_id uuid NOT NULL,
    observed_at timestamptz NOT NULL,
    journal_schema_version integer NOT NULL DEFAULT 1 CHECK (journal_schema_version > 0),
    PRIMARY KEY (org_id, agent_id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id)
);

CREATE TABLE agent_receipt_watermarks (
    org_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    max_generation generation_no NOT NULL,
    receipt_sequence seq_no NOT NULL,
    PRIMARY KEY (org_id, agent_id, resource_id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id)
);

CREATE TABLE secret_refs (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    project_id uuid,
    environment_id uuid,
    secret_key text NOT NULL CHECK (secret_key ~ '^[A-Z_][A-Z0-9_]{0,63}$'),
    generation generation_no NOT NULL DEFAULT 1,
    platform_generated boolean NOT NULL DEFAULT false,
    delivery_mode text NOT NULL CHECK (delivery_mode IN ('file', 'compat')),
    needs_review boolean NOT NULL DEFAULT false,
    archived_at timestamptz,
    PRIMARY KEY (org_id, id),
    UNIQUE NULLS NOT DISTINCT (org_id, project_id, environment_id, secret_key),
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id),
    CHECK (environment_id IS NULL OR project_id IS NOT NULL),
    CHECK (NOT platform_generated OR delivery_mode = 'file')
);

CREATE TABLE secret_versions (
    org_id uuid NOT NULL,
    secret_id uuid NOT NULL,
    id uuid NOT NULL,
    version_no generation_no NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('runtime', 'build', 'registry-pull', 'registry-push',
        'source-key', 'webhook', 'notification', 'backup', 'provider-cloudflare', 'provider-tailscale',
        'connector', 'tailnet-join')),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    provider_ciphertext_digest sha256_digest
        CHECK (provider_ciphertext_digest IS NULL OR purpose IN ('connector', 'tailnet-join')),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, secret_id, version_no),
    UNIQUE (org_id, id, purpose),
    UNIQUE (org_id, secret_id, id, purpose),
    FOREIGN KEY (org_id, secret_id) REFERENCES secret_refs (org_id, id)
);

CREATE TABLE secret_payloads (
    org_id uuid NOT NULL,
    version_id uuid NOT NULL,
    key_id text NOT NULL,
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 32 AND 131072),
    purpose text NOT NULL DEFAULT 'runtime',
    PRIMARY KEY (org_id, version_id),
    FOREIGN KEY (org_id, version_id, purpose) REFERENCES secret_versions (org_id, id, purpose)
);

CREATE TABLE placement_groups (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    name dns_label NOT NULL,
    runtime runtime_kind NOT NULL,
    region dns_label,
    edge_server_id uuid,
    generation generation_no NOT NULL DEFAULT 1,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, id, runtime),
    UNIQUE (org_id, name),
    FOREIGN KEY (org_id, edge_server_id) REFERENCES servers (org_id, id),
    CHECK (runtime = 'docker' OR edge_server_id IS NULL)
);

CREATE TABLE placement_group_targets (
    org_id uuid NOT NULL,
    group_id uuid NOT NULL,
    target_id uuid NOT NULL,
    runtime runtime_kind NOT NULL,
    PRIMARY KEY (org_id, group_id, target_id),
    FOREIGN KEY (org_id, group_id, runtime) REFERENCES placement_groups (org_id, id, runtime),
    FOREIGN KEY (org_id, target_id, runtime) REFERENCES targets (org_id, id, runtime)
);
CREATE INDEX placement_group_targets_target ON placement_group_targets (org_id, target_id);

CREATE TABLE placement_group_grants (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    group_id uuid NOT NULL,
    PRIMARY KEY (org_id, project_id, environment_id, group_id),
    FOREIGN KEY (org_id, group_id) REFERENCES placement_groups (org_id, id),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id)
);

CREATE TABLE build_pools (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    name dns_label NOT NULL,
    architecture text NOT NULL CHECK (architecture IN ('amd64', 'arm64')),
    max_concurrent integer NOT NULL CHECK (max_concurrent BETWEEN 1 AND 32),
    generation generation_no NOT NULL DEFAULT 1,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name)
);

CREATE TABLE build_pool_members (
    org_id uuid NOT NULL,
    pool_id uuid NOT NULL,
    server_id uuid NOT NULL,
    PRIMARY KEY (org_id, pool_id, server_id),
    FOREIGN KEY (org_id, pool_id) REFERENCES build_pools (org_id, id),
    FOREIGN KEY (org_id, server_id) REFERENCES servers (org_id, id)
);

CREATE TABLE source_connections (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    name dns_label NOT NULL,
    github_app_id text NOT NULL CHECK (github_app_id ~ '^[0-9]{1,20}$'),
    github_installation_id text NOT NULL CHECK (github_installation_id ~ '^[0-9]{1,20}$'),
    repository_id text NOT NULL CHECK (repository_id ~ '^[0-9]{1,20}$'),
    approved_branch text NOT NULL CHECK (length(approved_branch) BETWEEN 1 AND 255),
    private_key_version_id uuid NOT NULL,
    webhook_secret_version_id uuid NOT NULL,
    private_key_purpose text GENERATED ALWAYS AS ('source-key') STORED,
    webhook_secret_purpose text GENERATED ALWAYS AS ('webhook') STORED,
    generation generation_no NOT NULL DEFAULT 1,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name),
    FOREIGN KEY (org_id, private_key_version_id, private_key_purpose) REFERENCES secret_versions (org_id, id, purpose),
    FOREIGN KEY (org_id, webhook_secret_version_id, webhook_secret_purpose) REFERENCES secret_versions (org_id, id, purpose)
);

CREATE TABLE registry_accounts (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    name dns_label NOT NULL,
    origin text NOT NULL CHECK (origin LIKE 'https://%'),
    repository text NOT NULL CHECK (length(repository) BETWEEN 1 AND 256),
    pull_version_id uuid,
    push_version_id uuid,
    generation generation_no NOT NULL DEFAULT 1,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name),
    UNIQUE (org_id, origin, repository),
    FOREIGN KEY (org_id, pull_version_id) REFERENCES secret_versions (org_id, id),
    FOREIGN KEY (org_id, push_version_id) REFERENCES secret_versions (org_id, id),
    CHECK (pull_version_id IS NULL OR push_version_id IS NULL OR pull_version_id <> push_version_id)
);

CREATE TABLE applications (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    id uuid NOT NULL,
    name dns_label NOT NULL,
    source_id uuid,
    registry_id uuid,
    spec_digest sha256_digest NOT NULL,
    spec jsonb NOT NULL CHECK (jsonb_typeof(spec) = 'object'),
    generation generation_no NOT NULL DEFAULT 1,
    resource_version generation_no NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    archived_at timestamptz,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, project_id, environment_id, id),
    UNIQUE (org_id, project_id, environment_id, name),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id),
    FOREIGN KEY (org_id, source_id) REFERENCES source_connections (org_id, id),
    FOREIGN KEY (org_id, registry_id) REFERENCES registry_accounts (org_id, id)
);

CREATE TABLE artifact_submissions (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    id uuid NOT NULL,
    registry_id uuid NOT NULL,
    digest sha256_digest NOT NULL,
    source_sha text CHECK (source_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    platforms text[] NOT NULL CHECK (cardinality(platforms) BETWEEN 1 AND 2),
    protected_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, project_id, environment_id, application_id, id),
    UNIQUE (org_id, application_id, registry_id, digest),
    FOREIGN KEY (org_id, project_id, environment_id, application_id) REFERENCES applications (org_id, project_id, environment_id, id),
    FOREIGN KEY (org_id, registry_id) REFERENCES registry_accounts (org_id, id)
);

CREATE TABLE services (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    id uuid NOT NULL,
    name dns_label NOT NULL,
    availability text NOT NULL CHECK (availability IN ('replicated', 'singleton', 'stateful')),
    spec jsonb NOT NULL CHECK (jsonb_typeof(spec) = 'object'),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, project_id, environment_id, application_id, id),
    UNIQUE (org_id, application_id, name),
    FOREIGN KEY (org_id, project_id, environment_id, application_id) REFERENCES applications (org_id, project_id, environment_id, id)
);

CREATE TABLE volume_claims (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    id uuid NOT NULL,
    name dns_label NOT NULL,
    server_id uuid NOT NULL,
    size_bytes bigint NOT NULL CHECK (size_bytes > 0),
    access_mode text NOT NULL DEFAULT 'ReadWriteOnce' CHECK (access_mode = 'ReadWriteOnce'),
    generation generation_no NOT NULL DEFAULT 1,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, project_id, environment_id, id),
    UNIQUE (org_id, project_id, environment_id, name),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id),
    FOREIGN KEY (org_id, server_id) REFERENCES servers (org_id, id)
);

CREATE TABLE service_volume_mounts (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    service_id uuid NOT NULL,
    claim_id uuid NOT NULL,
    mount_path text NOT NULL CHECK (left(mount_path, 1) = '/'),
    read_only boolean NOT NULL,
    PRIMARY KEY (org_id, service_id, mount_path),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, service_id)
        REFERENCES services (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, claim_id)
        REFERENCES volume_claims (org_id, project_id, environment_id, id)
);

CREATE TABLE placements (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    id uuid NOT NULL,
    service_id uuid NOT NULL,
    group_id uuid NOT NULL,
    name dns_label NOT NULL,
    desired_replicas integer NOT NULL CHECK (desired_replicas BETWEEN 0 AND 100),
    max_per_server integer NOT NULL DEFAULT 1 CHECK (max_per_server = 1),
    server_pin uuid,
    generation generation_no NOT NULL DEFAULT 1,
    issued_restart_ordinal seq_no NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, project_id, environment_id, application_id, id),
    UNIQUE (org_id, id, group_id),
    UNIQUE (org_id, application_id, name),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, service_id)
        REFERENCES services (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, group_id)
        REFERENCES placement_group_grants (org_id, project_id, environment_id, group_id),
    FOREIGN KEY (org_id, server_pin) REFERENCES servers (org_id, id)
);

CREATE TABLE runtime_reservations (
    org_id uuid NOT NULL,
    target_id uuid NOT NULL,
    id uuid NOT NULL,
    cpu_millicores bigint NOT NULL CHECK (cpu_millicores >= 0),
    memory_bytes bigint NOT NULL CHECK (memory_bytes >= 0),
    released_at timestamptz,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, target_id, id),
    FOREIGN KEY (org_id, target_id) REFERENCES targets (org_id, id)
);
CREATE INDEX active_reservations ON runtime_reservations (org_id, target_id) WHERE released_at IS NULL;

CREATE TABLE assignments (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    id uuid NOT NULL,
    placement_id uuid NOT NULL,
    group_id uuid NOT NULL,
    slot integer NOT NULL CHECK (slot BETWEEN 1 AND 500),
    server_id uuid NOT NULL,
    target_id uuid NOT NULL,
    reservation_id uuid NOT NULL,
    observed_at timestamptz,
    retired_at timestamptz,
    active_group_id uuid GENERATED ALWAYS AS (CASE WHEN retired_at IS NULL THEN group_id END) STORED,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, placement_id)
        REFERENCES placements (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, placement_id, active_group_id) REFERENCES placements (org_id, id, group_id),
    FOREIGN KEY (org_id, active_group_id, target_id) REFERENCES placement_group_targets (org_id, group_id, target_id),
    FOREIGN KEY (org_id, server_id) REFERENCES servers (org_id, id),
    FOREIGN KEY (org_id, target_id, reservation_id) REFERENCES runtime_reservations (org_id, target_id, id),
    FOREIGN KEY (org_id, target_id, server_id) REFERENCES targets (org_id, id, server_id)
);
CREATE UNIQUE INDEX assignments_active_slot ON assignments (org_id, placement_id, slot) WHERE retired_at IS NULL;
CREATE UNIQUE INDEX assignments_active_host ON assignments (org_id, placement_id, server_id) WHERE retired_at IS NULL;

CREATE TABLE revisions (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    id uuid NOT NULL,
    spec_digest sha256_digest NOT NULL,
    source_sha text CHECK (source_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    immutable_spec jsonb NOT NULL CHECK (jsonb_typeof(immutable_spec) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id) REFERENCES applications (org_id, project_id, environment_id, id)
);
CREATE INDEX revisions_history ON revisions
    (org_id, project_id, environment_id, application_id, created_at DESC, id DESC);

CREATE TABLE revision_artifacts (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    revision_id uuid NOT NULL,
    artifact_id uuid NOT NULL,
    PRIMARY KEY (org_id, revision_id, artifact_id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, revision_id)
        REFERENCES revisions (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, artifact_id)
        REFERENCES artifact_submissions (org_id, project_id, environment_id, application_id, id)
);

CREATE TABLE revision_secrets (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    revision_id uuid NOT NULL,
    service_id uuid NOT NULL,
    version_id uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('build', 'runtime')),
    PRIMARY KEY (org_id, revision_id, service_id, version_id, purpose),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, revision_id)
        REFERENCES revisions (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, service_id)
        REFERENCES services (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, version_id, purpose) REFERENCES secret_versions (org_id, id, purpose)
);

CREATE TABLE releases (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    id uuid NOT NULL,
    revision_id uuid NOT NULL,
    active_revision_id uuid,
    previous_healthy_revision_id uuid,
    generation generation_no NOT NULL DEFAULT 1,
    observed_generation seq_no NOT NULL DEFAULT 0,
    phase text NOT NULL CHECK (phase IN ('Pending','Ready','Progressing','Degraded','Reconciled','Mixed')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, project_id, environment_id, id),
    UNIQUE (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, revision_id)
        REFERENCES revisions (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, active_revision_id)
        REFERENCES revisions (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, previous_healthy_revision_id)
        REFERENCES revisions (org_id, project_id, environment_id, application_id, id)
);
CREATE INDEX releases_history_keyset ON releases (org_id, application_id, created_at DESC, id DESC);

CREATE TABLE release_placements (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    release_id uuid NOT NULL,
    placement_id uuid NOT NULL,
    PRIMARY KEY (org_id, release_id, placement_id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, release_id)
        REFERENCES releases (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, placement_id)
        REFERENCES placements (org_id, project_id, environment_id, application_id, id)
);

CREATE TABLE release_target_states (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    release_id uuid NOT NULL,
    placement_id uuid NOT NULL,
    target_id uuid NOT NULL,
    serving_revision_id uuid,
    phase text NOT NULL CHECK (phase IN ('Pending','Prepare','Verify','Shift','Drain','Ready','Failed','Cancelled')),
    observed_generation seq_no NOT NULL,
    observed_at timestamptz NOT NULL,
    applied_restart_ordinal seq_no NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, release_id, placement_id, target_id),
    CHECK (applied_restart_ordinal = 0 OR serving_revision_id IS NOT NULL),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, release_id)
        REFERENCES releases (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, placement_id)
        REFERENCES placements (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, serving_revision_id)
        REFERENCES revisions (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, target_id) REFERENCES targets (org_id, id)
);

CREATE TABLE provider_accounts (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    name dns_label NOT NULL,
    provider_type text NOT NULL CHECK (provider_type IN ('cloudflare', 'tailscale')),
    provider_account_id text NOT NULL CHECK (length(provider_account_id) BETWEEN 1 AND 128),
    credential_version_id uuid NOT NULL,
    credential_purpose text GENERATED ALWAYS AS ('provider-' || provider_type) STORED,
    generation generation_no NOT NULL DEFAULT 1,
    scope_verified_at timestamptz,
    active boolean NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, id, provider_type),
    UNIQUE (org_id, name),
    FOREIGN KEY (org_id, credential_version_id, credential_purpose) REFERENCES secret_versions (org_id, id, purpose),
    CHECK (NOT active OR scope_verified_at IS NOT NULL),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE provider_zones (
    org_id uuid NOT NULL,
    account_id uuid NOT NULL,
    zone_id text NOT NULL CHECK (length(zone_id) BETWEEN 1 AND 128),
    zone_name fqdn NOT NULL,
    provider_type text NOT NULL DEFAULT 'cloudflare' CHECK (provider_type = 'cloudflare'),
    PRIMARY KEY (org_id, account_id, zone_id),
    FOREIGN KEY (org_id, account_id, provider_type) REFERENCES provider_accounts (org_id, id, provider_type)
);

CREATE TABLE provider_tailnet_tags (
    org_id uuid NOT NULL,
    account_id uuid NOT NULL,
    tag text NOT NULL CHECK (tag IN ('tag:codename-server', 'tag:codename-cp', 'tag:codename-ci')),
    provider_type text NOT NULL DEFAULT 'tailscale' CHECK (provider_type = 'tailscale'),
    PRIMARY KEY (org_id, account_id, tag),
    FOREIGN KEY (org_id, account_id, provider_type) REFERENCES provider_accounts (org_id, id, provider_type)
);

CREATE TABLE tunnels (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    group_id uuid NOT NULL,
    account_id uuid NOT NULL,
    runtime runtime_kind NOT NULL DEFAULT 'docker' CHECK (runtime = 'docker'),
    provider_type text NOT NULL DEFAULT 'cloudflare' CHECK (provider_type = 'cloudflare'),
    remote_id uuid,
    connector_version_id uuid,
    connector_purpose text NOT NULL DEFAULT 'connector' CHECK (connector_purpose = 'connector'),
    delete_operation_id uuid,
    generation generation_no NOT NULL DEFAULT 1,
    observed_generation seq_no NOT NULL DEFAULT 0,
    phase text NOT NULL CHECK (phase IN ('Pending', 'Provisioning', 'Connected', 'Disconnected', 'Rotating', 'Deleting', 'Deleted', 'Failed')),
    connector_count integer NOT NULL DEFAULT 0 CHECK (connector_count BETWEEN 0 AND 25),
    last_checked_at timestamptz,
    CHECK (phase NOT IN ('Deleting', 'Deleted') OR delete_operation_id IS NOT NULL),
    CHECK (phase <> 'Deleted' OR (observed_generation = generation AND connector_count = 0)),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, id, account_id, group_id),
    UNIQUE (org_id, group_id),
    UNIQUE (org_id, account_id, remote_id),
    FOREIGN KEY (org_id, group_id, runtime) REFERENCES placement_groups (org_id, id, runtime),
    FOREIGN KEY (org_id, account_id, provider_type) REFERENCES provider_accounts (org_id, id, provider_type),
    FOREIGN KEY (org_id, connector_version_id, connector_purpose) REFERENCES secret_versions (org_id, id, purpose),
    name dns_label,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE routes (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    service_id uuid NOT NULL,
    id uuid NOT NULL,
    host fqdn NOT NULL,
    port_name dns_label NOT NULL,
    exposure_mode text NOT NULL CHECK (exposure_mode IN ('edge', 'tunnel')),
    dns_mode text NOT NULL CHECK (dns_mode IN ('manual', 'managed')),
    routing_mode text NOT NULL CHECK (routing_mode IN ('single', 'manual')),
    tls_termination text CHECK (tls_termination IN ('edge', 'cloudflare')),
    selected_group_id uuid NOT NULL,
    tunnel_id uuid,
    account_id uuid,
    approved_origin_addresses inet[] NOT NULL DEFAULT '{}'::inet[],
    pending_operation_id uuid,
    pending_change text CHECK (pending_change IN ('delete', 'dns-change', 'exposure-change')),
    pending_exposure_mode text CHECK (pending_exposure_mode IN ('edge', 'tunnel')),
    pending_tunnel_id uuid,
    pending_account_id uuid,
    route_generation generation_no NOT NULL DEFAULT 1,
    observed_generation seq_no NOT NULL DEFAULT 0,
    last_probe_at timestamptz,
    certificate_expires_at timestamptz,
    CHECK ((pending_operation_id IS NULL) = (pending_change IS NULL)),
    CHECK ((pending_exposure_mode IS NOT NULL) = (pending_change IS NOT DISTINCT FROM 'exposure-change')),
    CHECK (pending_exposure_mode IS NULL OR pending_exposure_mode <> exposure_mode),
    CHECK ((pending_tunnel_id IS NOT NULL) = (pending_exposure_mode IS NOT DISTINCT FROM 'tunnel')),
    CHECK (pending_tunnel_id IS NULL OR pending_account_id IS NOT NULL),
    CHECK (pending_account_id IS NULL OR pending_exposure_mode IS NOT NULL),
    CHECK (pending_exposure_mode IS NULL OR dns_mode <> 'managed' OR pending_account_id IS NOT DISTINCT FROM account_id),
    CHECK (cardinality(approved_origin_addresses) <= 16 AND array_position(approved_origin_addresses,NULL) IS NULL),
    CHECK (cardinality(approved_origin_addresses) = 0 OR (dns_mode = 'managed' AND exposure_mode = 'edge')),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, project_id, environment_id, id),
    UNIQUE (org_id, id, host),
    UNIQUE (org_id, id, account_id, dns_mode),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, service_id)
        REFERENCES services (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, selected_group_id)
        REFERENCES placement_group_grants (org_id, project_id, environment_id, group_id),
    FOREIGN KEY (org_id, account_id) REFERENCES provider_accounts (org_id, id),
    FOREIGN KEY (org_id, tunnel_id, account_id, selected_group_id)
        REFERENCES tunnels (org_id, id, account_id, group_id),
    FOREIGN KEY (org_id, pending_account_id) REFERENCES provider_accounts (org_id, id),
    FOREIGN KEY (org_id, pending_tunnel_id, pending_account_id, selected_group_id)
        REFERENCES tunnels (org_id, id, account_id, group_id),
    CHECK ((exposure_mode = 'tunnel' AND tunnel_id IS NOT NULL AND account_id IS NOT NULL)
        OR (exposure_mode = 'edge' AND tunnel_id IS NULL)),
    CHECK (dns_mode <> 'managed' OR account_id IS NOT NULL),
    name dns_label,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, project_id, environment_id, name)
);

CREATE TABLE route_groups (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    route_id uuid NOT NULL,
    group_id uuid NOT NULL,
    PRIMARY KEY (org_id, route_id, group_id),
    FOREIGN KEY (org_id, project_id, environment_id, route_id)
        REFERENCES routes (org_id, project_id, environment_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, group_id)
        REFERENCES placement_group_grants (org_id, project_id, environment_id, group_id)
);

-- PK는 설치 전체에서 충돌을 막는다. API에는 기존 소유자 열람 권한을 주지 않는다.
CREATE TABLE host_reservations (
    host fqdn PRIMARY KEY,
    installation_id uuid NOT NULL REFERENCES installations (id),
    org_id uuid REFERENCES organizations (id),
    route_id uuid,
    reservation_kind text NOT NULL CHECK (reservation_kind IN ('management', 'reserved', 'route')),
    reservation_generation generation_no NOT NULL,
    UNIQUE (org_id, route_id, host),
    FOREIGN KEY (installation_id, org_id) REFERENCES organizations (installation_id, id),
    FOREIGN KEY (org_id, route_id, host) REFERENCES routes (org_id, id, host) DEFERRABLE INITIALLY DEFERRED,
    CHECK ((reservation_kind = 'route' AND org_id IS NOT NULL AND route_id IS NOT NULL)
        OR (reservation_kind <> 'route' AND org_id IS NULL AND route_id IS NULL))
);
ALTER TABLE routes ADD CONSTRAINT routes_host_reservation_fk
    FOREIGN KEY (org_id, id, host) REFERENCES host_reservations (org_id, route_id, host)
    DEFERRABLE INITIALLY DEFERRED;

-- 대기 증명은 호스트를 점유하지 않는다. 같은 호스트에 조직별 독립 요청을 둔다.
CREATE TABLE route_dns_challenges (
    org_id uuid NOT NULL REFERENCES organizations (id),
    host fqdn NOT NULL CHECK (octet_length('_codename-verify.' || host) <= 253),
    token text NOT NULL CHECK (token ~ '^[A-Z2-7]{26,}$'),
    issued_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL CHECK (expires_at = issued_at + interval '168 hours'),
    PRIMARY KEY (org_id, host)
);

CREATE TABLE dns_records (
    org_id uuid NOT NULL,
    route_id uuid NOT NULL,
    account_id uuid NOT NULL,
    dns_mode text GENERATED ALWAYS AS ('managed'::text) STORED,
    zone_id text NOT NULL,
    remote_record_id text NOT NULL,
    record_type text NOT NULL CHECK (record_type IN ('A', 'AAAA', 'CNAME')),
    owner_mark text NOT NULL CHECK (length(owner_mark) <= 100 AND owner_mark LIKE 'codename:%'),
    desired_value text NOT NULL,
    phase text NOT NULL DEFAULT 'Pending' CHECK (phase IN ('Pending','Written','Propagating','Verified','Failed','Orphaned')),
    observed_value text,
    propagation_started_at timestamptz,
    observed_at timestamptz,
    PRIMARY KEY (org_id, account_id, zone_id, remote_record_id),
    FOREIGN KEY (org_id, route_id, account_id, dns_mode) REFERENCES routes (org_id, id, account_id, dns_mode),
    FOREIGN KEY (org_id, account_id, zone_id) REFERENCES provider_zones (org_id, account_id, zone_id)
);
CREATE INDEX dns_records_by_route ON dns_records (org_id, route_id);

CREATE TABLE api_tokens (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    project_id uuid,
    environment_id uuid,
    application_id uuid,
    issued_by uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('pat', 'ci', 'ai')),
    scope_names text[] NOT NULL CHECK (cardinality(scope_names) BETWEEN 1 AND 32 AND array_position(scope_names, NULL) IS NULL),
    max_risk risk,
    toolsets text[],
    ip_allowlist cidr[],
    credential_generation generation_no NOT NULL,
    trust_generation generation_no NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    revoked_at timestamptz,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, id, issued_by),
    FOREIGN KEY (org_id, issued_by) REFERENCES memberships (org_id, user_id),
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id) REFERENCES applications (org_id, project_id, environment_id, id),
    CHECK (environment_id IS NULL OR project_id IS NOT NULL),
    CHECK (application_id IS NULL OR environment_id IS NOT NULL),
    CHECK (kind <> 'ci' OR application_id IS NOT NULL),
    CHECK ((kind = 'ai' AND max_risk IS NOT NULL AND cardinality(toolsets) BETWEEN 1 AND 6 AND toolsets IS NOT NULL)
        OR (kind <> 'ai' AND max_risk IS NULL AND toolsets IS NULL))
);

-- 토큰·불투명 ID 라우팅에 필요한 최소 인덱스다. 조회 결과는 API 응답으로 직접 사용하지 않는다.
CREATE TABLE api_token_index (
    token_mac sha256_digest PRIMARY KEY,
    org_id uuid NOT NULL,
    token_id uuid NOT NULL,
    UNIQUE (org_id, token_id),
    FOREIGN KEY (org_id, token_id) REFERENCES api_tokens (org_id, id) ON DELETE CASCADE
);

CREATE TABLE enrollment_token_index (
    token_mac sha256_digest PRIMARY KEY,
    org_id uuid NOT NULL,
    enrollment_id uuid NOT NULL,
    UNIQUE (org_id, enrollment_id),
    FOREIGN KEY (org_id, enrollment_id) REFERENCES enrollments (org_id, id) ON DELETE CASCADE
);

CREATE TABLE change_plans (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    project_id uuid,
    environment_id uuid,
    scope_key text GENERATED ALWAYS AS (coalesce(project_id::text, '-') || '/' || coalesce(environment_id::text, '-')) STORED,
    actor_id uuid NOT NULL,
    actor_kind text NOT NULL CHECK (actor_kind IN ('human', 'pat', 'ci', 'ai', 'trigger', 'system')),
    action text NOT NULL CHECK (length(action) BETWEEN 1 AND 96),
    subject_kind text NOT NULL,
    subject_id uuid NOT NULL,
    subject_name dns_label,
    input_digest sha256_digest NOT NULL,
    diff_digest sha256_digest NOT NULL,
    plan_digest sha256_digest NOT NULL,
    typed_input jsonb NOT NULL CHECK (jsonb_typeof(typed_input) = 'object'),
    sanitized_diff jsonb NOT NULL CHECK (jsonb_typeof(sanitized_diff) = 'array'),
    base_generation seq_no NOT NULL,
    base_policy_generation generation_no NOT NULL,
    trust_generation generation_no NOT NULL,
    risk_level risk NOT NULL CHECK (risk_level <> 'read'),
    CHECK (risk_level <> 'destructive' OR subject_name IS NOT NULL),
    impact text NOT NULL CHECK (impact IN ('instant', 'rolling', 'rebuild', 'disruptive', 'data')),
    irreversible boolean NOT NULL DEFAULT false CHECK (NOT irreversible OR risk_level = 'destructive'),
    change_count integer NOT NULL CHECK (change_count BETWEEN 0 AND 500),
    phase plan_phase NOT NULL,
    stale_reason text,
    stale_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    resource_fence seq_no NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, id, plan_digest),
    UNIQUE (org_id, id, plan_digest, scope_key),
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id),
    CHECK (environment_id IS NULL OR project_id IS NOT NULL),
    CHECK (stale_reason IS NULL OR (phase = 'Stale' AND stale_reason = 'ai-disabled'))
);
CREATE INDEX change_plans_expiry ON change_plans (org_id, expires_at, id);
CREATE INDEX change_plans_scope ON change_plans (org_id, project_id, environment_id, created_at DESC, id);

-- 값 입력 계획에는 암호문과 내부 식별자만 둔다. 목적별 recipient는 worker의 인가 경계에 둔다.
CREATE TABLE staged_secret_values (
    org_id uuid NOT NULL,
    plan_id uuid NOT NULL,
    id uuid NOT NULL,
    key_id text,
    ciphertext bytea CHECK (octet_length(ciphertext) BETWEEN 32 AND 131072),
    request_mac sha256_digest NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    CHECK ((key_id IS NULL) = (consumed_at IS NOT NULL)),
    CHECK ((ciphertext IS NULL) = (consumed_at IS NOT NULL)),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, plan_id),
    FOREIGN KEY (org_id, plan_id) REFERENCES change_plans (org_id, id)
);
CREATE INDEX stage_expiry ON staged_secret_values (org_id, expires_at) WHERE consumed_at IS NULL;

CREATE TABLE approvals (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    plan_id uuid NOT NULL,
    plan_digest sha256_digest NOT NULL,
    phase approval_phase NOT NULL DEFAULT 'Pending',
    decided_by uuid,
    mfa_at timestamptz,
    mfa_challenge_id uuid REFERENCES mfa_consumptions (challenge_id),
    decided_at timestamptz,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, plan_id),
    FOREIGN KEY (org_id, plan_id, plan_digest) REFERENCES change_plans (org_id, id, plan_digest),
    FOREIGN KEY (org_id, decided_by) REFERENCES memberships (org_id, user_id),
    CHECK ((decided_by IS NULL) = (decided_at IS NULL)),
    CHECK (phase NOT IN ('Approved', 'Denied', 'Consumed') OR (mfa_at IS NOT NULL AND decided_by IS NOT NULL AND mfa_challenge_id IS NOT NULL))
);

CREATE TABLE confirmation_tokens (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    issued_by uuid NOT NULL,
    token_mac sha256_digest NOT NULL,
    risk_level risk NOT NULL,
    max_changes integer,
    plan_id uuid,
    plan_digest sha256_digest,
    trust_generation generation_no NOT NULL,
    policy_generation generation_no NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    credential_generation generation_no,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, token_mac),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id),
    FOREIGN KEY (org_id, issued_by) REFERENCES memberships (org_id, user_id),
    CONSTRAINT confirmation_tokens_plan_fk FOREIGN KEY (org_id, plan_id, plan_digest)
        REFERENCES change_plans (org_id, id, plan_digest),
    CHECK ((risk_level = 'sensitive' AND max_changes IS NOT NULL AND max_changes BETWEEN 1 AND 100
            AND plan_id IS NULL AND plan_digest IS NULL)
        OR (risk_level = 'destructive' AND plan_id IS NOT NULL AND plan_digest IS NOT NULL AND max_changes IS NULL))
);
CREATE TABLE pending_ai_approval_slots (
    org_id uuid NOT NULL,
    token_id uuid NOT NULL,
    plan_id uuid NOT NULL,
    slot smallint NOT NULL CHECK (slot BETWEEN 1 AND 3),
    PRIMARY KEY (org_id, token_id, slot),
    UNIQUE (org_id, plan_id),
    FOREIGN KEY (org_id, token_id) REFERENCES api_tokens (org_id, id),
    FOREIGN KEY (org_id, plan_id) REFERENCES change_plans (org_id, id)
);

CREATE TABLE confirmation_consumptions (
    org_id uuid NOT NULL,
    token_id uuid NOT NULL,
    plan_id uuid NOT NULL,
    consumed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, token_id),
    FOREIGN KEY (org_id, token_id) REFERENCES confirmation_tokens (org_id, id),
    FOREIGN KEY (org_id, plan_id) REFERENCES change_plans (org_id, id)
);
CREATE TABLE operations (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    project_id uuid,
    environment_id uuid,
    scope_key text GENERATED ALWAYS AS (coalesce(project_id::text, '-') || '/' || coalesce(environment_id::text, '-')) STORED,
    plan_id uuid NOT NULL,
    plan_digest sha256_digest NOT NULL,
    actor_id uuid NOT NULL,
    subject_kind text NOT NULL,
    subject_id uuid NOT NULL,
    action text NOT NULL,
    scope_kind text NOT NULL CHECK (scope_kind IN ('installation', 'organization', 'project', 'environment')),
    authority text NOT NULL CHECK (authority IN ('managed', 'github-trigger', 'backup-scheduler', 'controller')),
    authority_ref uuid NOT NULL,
    trust_generation generation_no NOT NULL,
    policy_generation generation_no NOT NULL,
    phase operation_phase NOT NULL DEFAULT 'Queued',
    reason text CHECK (reason IN ('result-unknown','principal-revoked','ai-disabled','policy-changed','cp-history-regressed','risk-escalated')),
    CHECK (CASE phase WHEN 'Held' THEN reason IS NOT NULL
        WHEN 'Cancelled' THEN reason IS NULL OR reason = 'ai-disabled' ELSE reason IS NULL END),
    release_id uuid,
    failure_class text,
    retry_at timestamptz,
    cancel_requested_at timestamptz,
    finished_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, plan_id),
    UNIQUE (org_id, id, plan_id, subject_id),
    UNIQUE (org_id, id, plan_digest, subject_id, policy_generation, authority),
    FOREIGN KEY (org_id, plan_id, plan_digest, scope_key) REFERENCES change_plans (org_id, id, plan_digest, scope_key),
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, release_id)
        REFERENCES releases (org_id, project_id, environment_id, id),
    CHECK ((scope_kind IN ('installation', 'organization') AND project_id IS NULL AND environment_id IS NULL)
        OR (scope_kind = 'project' AND project_id IS NOT NULL AND environment_id IS NULL)
        OR (scope_kind = 'environment' AND project_id IS NOT NULL AND environment_id IS NOT NULL)),
    CHECK (release_id IS NULL OR scope_kind = 'environment'),
    CHECK ((finished_at IS NOT NULL) = (phase IN ('Succeeded', 'Failed', 'Cancelled', 'PartiallyApplied')))
);
CREATE INDEX operations_scope_history ON operations (org_id, project_id, environment_id, created_at DESC, id);
CREATE INDEX operations_subject_history ON operations (org_id, subject_id, created_at DESC, id);
CREATE INDEX operations_active_actor ON operations (org_id, actor_id, phase) WHERE finished_at IS NULL;

CREATE TABLE agent_identity_quarantines (
    installation_id uuid NOT NULL,
    org_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    trust_generation generation_no NOT NULL,
    enrollment_generation generation_no NOT NULL,
    incident_id uuid NOT NULL DEFAULT gen_random_uuid(),
    detected_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    previous_certificate_fingerprint sha256_digest NOT NULL,
    previous_remote_address inet NOT NULL,
    incoming_certificate_fingerprint sha256_digest NOT NULL,
    incoming_remote_address inet NOT NULL,
    released_at timestamptz,
    released_by uuid,
    release_operation_id uuid,
    release_mfa_challenge_id uuid UNIQUE,
    PRIMARY KEY (org_id, incident_id),
    FOREIGN KEY (installation_id, org_id) REFERENCES organizations (installation_id, id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id),
    FOREIGN KEY (org_id, released_by) REFERENCES memberships (org_id, user_id),
    FOREIGN KEY (org_id, release_operation_id) REFERENCES operations (org_id, id),
    FOREIGN KEY (release_mfa_challenge_id) REFERENCES mfa_consumptions (challenge_id),
    CHECK (num_nonnulls(released_at, released_by, release_operation_id, release_mfa_challenge_id) IN (0, 4)),
    CHECK (released_at IS NULL OR released_at >= detected_at)
);
CREATE UNIQUE INDEX agent_identity_quarantines_current
    ON agent_identity_quarantines (org_id, agent_id, trust_generation, enrollment_generation) WHERE released_at IS NULL;

ALTER TABLE tunnels ADD FOREIGN KEY (org_id, delete_operation_id) REFERENCES operations (org_id, id);
ALTER TABLE routes ADD FOREIGN KEY (org_id, pending_operation_id) REFERENCES operations (org_id, id);

-- 정식 URI의 불투명 ID로 조직 거래를 고른다. 읽을 권한은 별도 인가에서 확인한다.
CREATE TABLE plan_index (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    FOREIGN KEY (org_id, id) REFERENCES change_plans (org_id, id) ON DELETE CASCADE
);
CREATE TABLE operation_index (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    FOREIGN KEY (org_id, id) REFERENCES operations (org_id, id) ON DELETE CASCADE
);
CREATE TABLE source_hook_index (
    hook_id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    source_id uuid NOT NULL,
    UNIQUE (org_id, source_id),
    FOREIGN KEY (org_id, source_id) REFERENCES source_connections (org_id, id) ON DELETE CASCADE
);

CREATE TABLE idempotency_keys (
    org_id uuid NOT NULL REFERENCES organizations (id),
    actor_id uuid NOT NULL,
    scope_digest sha256_digest NOT NULL,
    action text NOT NULL CHECK (length(action) BETWEEN 1 AND 96),
    key_mac sha256_digest NOT NULL,
    input_fingerprint sha256_digest NOT NULL,
    plan_id uuid,
    operation_id uuid,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, actor_id, scope_digest, action, key_mac),
    FOREIGN KEY (org_id, plan_id) REFERENCES change_plans (org_id, id),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id),
    CHECK (num_nonnulls(plan_id, operation_id) = 1),
    CHECK (expires_at > created_at)
);
CREATE INDEX idempotency_expiry ON idempotency_keys (org_id, expires_at);

-- 자격 또는 사람 결정의 재시도에는 결과 참조만 보존한다. 일회 값의 재전송을 방지한다.
CREATE TABLE decision_replays (
    org_id uuid NOT NULL REFERENCES organizations (id),
    actor_id uuid NOT NULL,
    action text NOT NULL,
    key_mac sha256_digest NOT NULL,
    input_fingerprint sha256_digest NOT NULL,
    result_ref uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, actor_id, action, key_mac),
    CHECK (expires_at > created_at)
);

CREATE TABLE rate_buckets (
    org_id uuid NOT NULL REFERENCES organizations (id),
    principal_id uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('api-read', 'ai-read', 'ai-plan', 'ai-apply')),
    bucket_start timestamptz NOT NULL,
    request_count integer NOT NULL DEFAULT 0 CHECK (request_count >= 0),
    PRIMARY KEY (org_id, principal_id, purpose, bucket_start)
);

CREATE TABLE webhook_deliveries (
    org_id uuid NOT NULL,
    source_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    delivery_id uuid NOT NULL,
    event_type text NOT NULL CHECK (event_type IN ('ping','push')),
    raw_body bytea NOT NULL CHECK (octet_length(raw_body) BETWEEN 1 AND 1048576),
    body_digest sha256_digest GENERATED ALWAYS AS (sha256(raw_body)) STORED,
    signature_header text NOT NULL CHECK (signature_header ~ '^sha256=[a-f0-9]{64}$'),
    received_at timestamptz NOT NULL DEFAULT now(),
    processed_at timestamptz CHECK (processed_at IS NULL OR processed_at >= received_at),
    verified boolean NOT NULL DEFAULT false CHECK (NOT verified OR processed_at IS NOT NULL),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, source_id, delivery_id, body_digest, signature_header, event_type),
    FOREIGN KEY (org_id, source_id) REFERENCES source_connections (org_id, id)
);
CREATE INDEX webhook_pending ON webhook_deliveries (org_id, received_at, id) WHERE processed_at IS NULL;
CREATE UNIQUE INDEX webhook_verified_delivery ON webhook_deliveries (org_id, source_id, delivery_id) WHERE verified;
CREATE UNIQUE INDEX webhook_verified_body ON webhook_deliveries (org_id, source_id, body_digest) WHERE verified;
CREATE INDEX webhook_retention ON webhook_deliveries (org_id, processed_at, id) WHERE processed_at IS NOT NULL;

CREATE TABLE operation_steps (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    step_no integer NOT NULL CHECK (step_no >= 0),
    attempt integer NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    work_digest sha256_digest NOT NULL,
    target_id uuid,
    agent_id uuid,
    lease_holder uuid,
    lease_fence seq_no NOT NULL DEFAULT 0,
    lease_expires_at timestamptz,
    completed_at timestamptz,
    provider_attempt_started_at timestamptz,
    PRIMARY KEY (org_id, operation_id, step_no),
    UNIQUE (org_id, operation_id, step_no, work_digest),
    UNIQUE (org_id, operation_id, step_no, work_digest, target_id, agent_id),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id),
    FOREIGN KEY (org_id, target_id) REFERENCES targets (org_id, id),
    FOREIGN KEY (org_id, agent_id, target_id) REFERENCES agents (org_id, id, target_id),
    CHECK (agent_id IS NULL OR target_id IS NOT NULL),
    CHECK ((lease_holder IS NULL) = (lease_expires_at IS NULL))
);

-- 별도 생성자 권한을 가진 이 증거는 승인 당시 주체·위임을 보존한다.
CREATE TABLE operation_authorizations (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    policy_generation generation_no NOT NULL,
    subject_id uuid NOT NULL,
    authorized_by uuid NOT NULL,
    plan_digest sha256_digest NOT NULL,
    authority text NOT NULL CHECK (authority IN ('managed', 'github-trigger', 'backup-scheduler', 'controller')),
    principal_user_id uuid,
    principal_session_id uuid,
    principal_token_id uuid,
    authorized_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, operation_id),
    FOREIGN KEY (org_id, operation_id, plan_digest, subject_id, policy_generation, authority)
        REFERENCES operations (org_id, id, plan_digest, subject_id, policy_generation, authority),
    FOREIGN KEY (org_id, principal_user_id) REFERENCES memberships (org_id, user_id),
    FOREIGN KEY (principal_session_id, principal_user_id) REFERENCES human_sessions (id, user_id),
    FOREIGN KEY (org_id, principal_token_id, principal_user_id) REFERENCES api_tokens (org_id, id, issued_by),
    CHECK ((authority = 'managed' AND principal_user_id IS NOT NULL
            AND num_nonnulls(principal_session_id, principal_token_id) = 1)
        OR (authority <> 'managed' AND num_nonnulls(principal_user_id, principal_session_id, principal_token_id) = 0))
);

CREATE TABLE resource_fences (
    org_id uuid NOT NULL,
    target_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    resource_generation generation_no NOT NULL,
    fence_token generation_no NOT NULL,
    work_digest sha256_digest NOT NULL,
    PRIMARY KEY (org_id, target_id, resource_id),
    UNIQUE (org_id, target_id, resource_id, resource_generation, fence_token, work_digest),
    FOREIGN KEY (org_id, target_id) REFERENCES targets (org_id, id)
);

CREATE TABLE step_signing_intents (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    step_no integer NOT NULL,
    sequence_no generation_no NOT NULL,
    attempt integer NOT NULL CHECK (attempt >= 1),
    target_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    role agent_role NOT NULL,
    resource_id uuid NOT NULL,
    resource_generation generation_no NOT NULL,
    resource_fence generation_no NOT NULL,
    work_digest sha256_digest NOT NULL,
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 32),
    authorized_action text NOT NULL CHECK (authorized_action IN (
        'EnsureRevision', 'SetReplicas', 'RetireRevision', 'EnsureVolume', 'ApplyRoute', 'RunBuild',
        'DeliverSecret', 'ApplyAgentUpgrade', 'EnsureTunnelConnector', 'RetireTunnelConnector'
    )),
    canonical_input bytea NOT NULL CHECK (octet_length(canonical_input) <= 262144),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '60 seconds'),
    policy_generation generation_no NOT NULL,
    enrollment_generation generation_no NOT NULL,
    trust_generation generation_no NOT NULL,
    lease_fence generation_no NOT NULL,
    delivery_key_id sha256_digest,
    delivery_secret_id uuid,
    delivery_secret_version_id uuid,
    delivery_purpose text,
    PRIMARY KEY (org_id, operation_id, step_no, sequence_no),
    UNIQUE (org_id, operation_id, step_no, sequence_no, work_digest, target_id, agent_id, attempt),
    UNIQUE (org_id, operation_id, step_no, attempt),
    UNIQUE (org_id, nonce),
    FOREIGN KEY (org_id, operation_id, step_no, work_digest, target_id, agent_id)
        REFERENCES operation_steps (org_id, operation_id, step_no, work_digest, target_id, agent_id),
    FOREIGN KEY (org_id, agent_id, enrollment_generation, delivery_key_id)
        REFERENCES agent_sealing_keys (org_id, agent_id, enrollment_generation, key_id),
    FOREIGN KEY (org_id, delivery_secret_id, delivery_secret_version_id, delivery_purpose)
        REFERENCES secret_versions (org_id, secret_id, id, purpose),
    CHECK (num_nonnulls(delivery_key_id, delivery_secret_id, delivery_secret_version_id, delivery_purpose)
        = CASE WHEN authorized_action = 'DeliverSecret' THEN 4 ELSE 0 END)
);
CREATE INDEX signing_deliveries_by_key ON step_signing_intents (org_id, agent_id, delivery_key_id)
    WHERE delivery_key_id IS NOT NULL;
CREATE INDEX signing_resource_order ON step_signing_intents (org_id, target_id, resource_id, resource_generation, resource_fence);
CREATE INDEX signing_intents_by_target ON step_signing_intents (org_id, agent_id, expires_at);

CREATE TABLE signed_envelopes (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    step_no integer NOT NULL,
    sequence_no generation_no NOT NULL,
    key_id text NOT NULL,
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    signed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, operation_id, step_no, sequence_no),
    FOREIGN KEY (org_id, operation_id, step_no, sequence_no)
        REFERENCES step_signing_intents (org_id, operation_id, step_no, sequence_no)
);

CREATE TABLE work_receipts (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    step_no integer NOT NULL,
    work_digest sha256_digest NOT NULL,
    sequence_no generation_no NOT NULL,
    attempt integer NOT NULL CHECK (attempt >= 1),
    agent_id uuid NOT NULL,
    target_id uuid NOT NULL,
    phase text NOT NULL CHECK (phase IN ('Accepted', 'Completed', 'Rejected', 'ResultUnknown')),
    observed_generation seq_no NOT NULL,
    result_code text CHECK (result_code ~ '^E-[A-Z]+-[0-9]{3}$'),
    safe_evidence jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(safe_evidence) = 'object'),
    report_counter generation_no NOT NULL,
    report_content_digest sha256_digest NOT NULL,
    report_digest sha256_digest NOT NULL,
    report_signing_bytes bytea NOT NULL CHECK (octet_length(report_signing_bytes) BETWEEN 1 AND 262144),
    report_key_id text NOT NULL,
    report_signature bytea NOT NULL CHECK (octet_length(report_signature) = 64),
    committed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, operation_id, step_no, sequence_no, phase),
    CHECK (report_digest = sha256(report_signing_bytes)),
    FOREIGN KEY (org_id, operation_id, step_no, work_digest, target_id, agent_id)
        REFERENCES operation_steps (org_id, operation_id, step_no, work_digest, target_id, agent_id),
    FOREIGN KEY (org_id, operation_id, step_no, sequence_no)
        REFERENCES signed_envelopes (org_id, operation_id, step_no, sequence_no),
    FOREIGN KEY (org_id, operation_id, step_no, sequence_no, work_digest, target_id, agent_id, attempt)
        REFERENCES step_signing_intents (org_id, operation_id, step_no, sequence_no, work_digest, target_id, agent_id, attempt)
);
CREATE UNIQUE INDEX work_receipts_one_completion ON work_receipts (org_id, operation_id, step_no) WHERE phase = 'Completed';

CREATE TABLE outbox (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    operation_id uuid,
    event_kind text NOT NULL,
    dedup_key text NOT NULL,
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    trust_generation generation_no NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    visible_at timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, event_kind, dedup_key),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id)
);
CREATE INDEX outbox_pending ON outbox (org_id, visible_at, id) WHERE published_at IS NULL;

CREATE TABLE dispatch_organizations (
    org_id uuid PRIMARY KEY,
    installation_id uuid NOT NULL REFERENCES installations (id),
    next_check_at timestamptz NOT NULL,
    FOREIGN KEY (installation_id, org_id) REFERENCES organizations (installation_id, id)
);
CREATE INDEX dispatch_due ON dispatch_organizations (next_check_at, org_id);

CREATE TABLE tailnet_join_material (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    server_id uuid NOT NULL,
    account_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    provider_type text NOT NULL DEFAULT 'tailscale' CHECK (provider_type = 'tailscale'),
    token_version_id uuid NOT NULL,
    token_purpose text NOT NULL DEFAULT 'tailnet-join' CHECK (token_purpose = 'tailnet-join'),
    expires_at timestamptz NOT NULL,
    claimed_at timestamptz,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, operation_id),
    FOREIGN KEY (org_id, server_id) REFERENCES servers (org_id, id),
    FOREIGN KEY (org_id, account_id, provider_type) REFERENCES provider_accounts (org_id, id, provider_type),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id),
    FOREIGN KEY (org_id, token_version_id, token_purpose) REFERENCES secret_versions (org_id, id, purpose)
);

CREATE TABLE backup_destinations (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    installation_id uuid NOT NULL REFERENCES installations (id),
    name dns_label NOT NULL,
    endpoint text NOT NULL CHECK (endpoint LIKE 'https://%'),
    bucket text NOT NULL CHECK (length(bucket) BETWEEN 3 AND 63),
    prefix text NOT NULL DEFAULT '' CHECK (length(prefix) <= 128),
    credential_version_id uuid NOT NULL,
    credential_purpose text NOT NULL DEFAULT 'backup' CHECK (credential_purpose = 'backup'),
    generation generation_no NOT NULL DEFAULT 1,
    checked_at timestamptz,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, installation_id, id),
    UNIQUE (org_id, installation_id, name),
    FOREIGN KEY (org_id, credential_version_id, credential_purpose) REFERENCES secret_versions (org_id, id, purpose)
);

CREATE TABLE backup_policies (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    installation_id uuid NOT NULL REFERENCES installations (id),
    name dns_label NOT NULL,
    destination_id uuid NOT NULL,
    schedule text NOT NULL DEFAULT 'daily' CHECK (schedule = 'daily'),
    retention_days integer NOT NULL CHECK (retention_days BETWEEN 1 AND 365),
    generation generation_no NOT NULL DEFAULT 1,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, installation_id, id),
    UNIQUE (org_id, installation_id, name),
    FOREIGN KEY (org_id, installation_id, destination_id) REFERENCES backup_destinations (org_id, installation_id, id)
);

CREATE TABLE backups (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    phase text NOT NULL CHECK (phase IN ('Running', 'Succeeded', 'Failed', 'Verified', 'VerifyFailed')),
    encrypted_manifest_digest sha256_digest,
    encrypted_artifact_digest sha256_digest,
    object_key text,
    completed_at timestamptz,
    verified_at timestamptz,
    retain_until timestamptz,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, operation_id),
    FOREIGN KEY (org_id, installation_id, policy_id) REFERENCES backup_policies (org_id, installation_id, id),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id),
    CHECK (phase NOT IN ('Succeeded', 'Verified', 'VerifyFailed')
        OR (encrypted_artifact_digest IS NOT NULL AND encrypted_manifest_digest IS NOT NULL AND completed_at IS NOT NULL AND object_key IS NOT NULL))
);
CREATE INDEX backups_retention ON backups (org_id, retain_until, id) WHERE retain_until IS NOT NULL;

CREATE TABLE backup_verifications (
    org_id uuid NOT NULL,
    backup_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    checked_at timestamptz NOT NULL,
    observed_digest sha256_digest,
    result_code text CHECK (result_code ~ '^E-[A-Z]+-[0-9]{3}$'),
    PRIMARY KEY (org_id, backup_id, operation_id),
    FOREIGN KEY (org_id, backup_id) REFERENCES backups (org_id, id),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id)
);

CREATE TABLE scheduled_actions (
    org_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    due_at timestamptz NOT NULL,
    operation_id uuid,
    trust_generation generation_no NOT NULL,
    PRIMARY KEY (org_id, policy_id, due_at),
    FOREIGN KEY (org_id, policy_id) REFERENCES backup_policies (org_id, id),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id)
);

CREATE TABLE logs (
    org_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    operation_id uuid,
    agent_id uuid NOT NULL,
    spool_epoch uuid NOT NULL,
    spool_offset seq_no NOT NULL,
    stream_type text NOT NULL CHECK (stream_type IN ('build', 'runtime')),
    application_id uuid NOT NULL,
    service_id uuid,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    observed_at timestamptz NOT NULL,
    safe_text text NOT NULL CHECK (octet_length(safe_text) <= 16384),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, agent_id, spool_epoch, spool_offset),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id)
        REFERENCES applications (org_id, project_id, environment_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, service_id)
        REFERENCES services (org_id, project_id, environment_id, application_id, id)
);
CREATE INDEX logs_app_read ON logs (org_id, application_id, observed_at, id);
CREATE INDEX logs_operation_read ON logs (org_id, operation_id, observed_at, id) WHERE operation_id IS NOT NULL;

CREATE TABLE log_spool_offsets (
    org_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    spool_epoch uuid NOT NULL,
    next_offset seq_no NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, agent_id, spool_epoch),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id)
);

CREATE TABLE log_gaps (
    org_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    spool_epoch uuid NOT NULL,
    start_offset seq_no NOT NULL,
    end_offset seq_no NOT NULL CHECK (end_offset > start_offset),
    reason text NOT NULL,
    observed_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, agent_id, spool_epoch, start_offset),
    FOREIGN KEY (org_id, agent_id, spool_epoch) REFERENCES log_spool_offsets (org_id, agent_id, spool_epoch)
);

CREATE TABLE resource_observations (
    org_id uuid NOT NULL,
    target_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    observation_seq seq_no NOT NULL,
    observed_at timestamptz NOT NULL,
    trust_generation generation_no NOT NULL,
    observation jsonb NOT NULL CHECK (jsonb_typeof(observation) = 'object'),
    report_counter generation_no NOT NULL,
    report_content_digest sha256_digest NOT NULL,
    report_digest sha256_digest NOT NULL,
    report_signing_bytes bytea NOT NULL CHECK (octet_length(report_signing_bytes) BETWEEN 1 AND 262144),
    report_key_id text NOT NULL,
    report_signature bytea NOT NULL CHECK (octet_length(report_signature) = 64),
    PRIMARY KEY (org_id, target_id, agent_id, observation_seq),
    CHECK (report_digest = sha256(report_signing_bytes)),
    FOREIGN KEY (org_id, agent_id, target_id) REFERENCES agents (org_id, id, target_id)
);
CREATE INDEX observations_latest ON resource_observations (org_id, target_id, observed_at DESC);

CREATE TABLE notification_channels (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    name dns_label NOT NULL,
    endpoint text NOT NULL CHECK (endpoint LIKE 'https://%'),
    event_types text[] NOT NULL CHECK (cardinality(event_types) BETWEEN 1 AND 32),
    credential_version_id uuid,
    credential_purpose text NOT NULL DEFAULT 'notification' CHECK (credential_purpose = 'notification'),
    generation generation_no NOT NULL DEFAULT 1,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name),
    FOREIGN KEY (org_id, credential_version_id, credential_purpose) REFERENCES secret_versions (org_id, id, purpose),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE domain_events (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL,
    project_id uuid,
    environment_id uuid,
    event_type text NOT NULL CHECK (event_type LIKE 'example.codename.%'),
    source text NOT NULL,
    occurred_at timestamptz NOT NULL,
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id),
    CHECK (environment_id IS NULL OR project_id IS NOT NULL)
);
CREATE INDEX domain_events_source ON domain_events (org_id, source, occurred_at DESC, id DESC);
CREATE STATISTICS domain_events_scope (dependencies) ON org_id, project_id, environment_id FROM domain_events;
CREATE INDEX domain_events_history ON domain_events (org_id, project_id, environment_id, occurred_at DESC, id);

CREATE TABLE notification_deliveries (
    org_id uuid NOT NULL,
    channel_id uuid NOT NULL,
    event_id uuid,
    test_operation_id uuid,
    id uuid NOT NULL,
    attempt integer NOT NULL CHECK (attempt >= 1),
    outcome text NOT NULL CHECK (outcome IN ('pending', 'delivered', 'failed')),
    created_at timestamptz NOT NULL,
    retry_at timestamptz,
    PRIMARY KEY (org_id, id),
    UNIQUE NULLS NOT DISTINCT (org_id, channel_id, event_id, test_operation_id, attempt),
    FOREIGN KEY (org_id, channel_id) REFERENCES notification_channels (org_id, id),
    FOREIGN KEY (org_id, event_id) REFERENCES domain_events (org_id, id),
    FOREIGN KEY (org_id, test_operation_id) REFERENCES operations (org_id, id),
    CHECK (num_nonnulls(event_id, test_operation_id) = 1)
);

CREATE TABLE audit_events (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    public_id uuid NOT NULL,
    subject_actor uuid,
    operation_id uuid,
    plan_id uuid,
    request_id uuid NOT NULL,
    action text NOT NULL,
    result text NOT NULL CHECK (result IN ('allowed','denied','completed','failed')),
    safe_fields jsonb NOT NULL CHECK (jsonb_typeof(safe_fields) = 'object'),
    occurred_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, public_id),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id),
    FOREIGN KEY (org_id, plan_id) REFERENCES change_plans (org_id, id)
);
CREATE INDEX audit_events_operation ON audit_events (org_id, operation_id, id)
    WHERE operation_id IS NOT NULL;
CREATE INDEX audit_events_history ON audit_events (org_id, occurred_at DESC, id);

CREATE TABLE installation_audit (
    installation_id uuid NOT NULL REFERENCES installations (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    request_id uuid NOT NULL,
    action text NOT NULL,
    decision text NOT NULL,
    safe_fields jsonb NOT NULL CHECK (jsonb_typeof(safe_fields) = 'object'),
    occurred_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (installation_id, id)
);

CREATE TABLE enrollment_decisions (
    org_id uuid NOT NULL,
    enrollment_id uuid NOT NULL,
    approver_id uuid NOT NULL,
    mfa_at timestamptz NOT NULL,
    mfa_challenge_id uuid NOT NULL REFERENCES mfa_consumptions (challenge_id),
    csr_fingerprint sha256_digest NOT NULL,
    PRIMARY KEY (org_id, enrollment_id),
    UNIQUE (org_id, enrollment_id, approver_id, csr_fingerprint),
    FOREIGN KEY (org_id, enrollment_id) REFERENCES enrollments (org_id, id),
    FOREIGN KEY (org_id, approver_id) REFERENCES memberships (org_id, user_id)
);
ALTER TABLE enrollments
    ADD COLUMN approval_ref uuid GENERATED ALWAYS AS (CASE WHEN phase = 'Approved' THEN id END) STORED,
    ADD CHECK (phase <> 'Approved' OR csr_fingerprint IS NOT NULL),
    ADD FOREIGN KEY (org_id, approval_ref, request_approved_by, csr_fingerprint)
        REFERENCES enrollment_decisions (org_id, enrollment_id, approver_id, csr_fingerprint);

CREATE TABLE receipt_inbox (
    org_id uuid NOT NULL REFERENCES organizations (id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    frame bytea NOT NULL CHECK (octet_length(frame) BETWEEN 1 AND 262144),
    received_at timestamptz NOT NULL DEFAULT now(),
    processed_at timestamptz CHECK (processed_at IS NULL OR processed_at >= received_at),
    PRIMARY KEY (org_id, id)
);
CREATE INDEX receipt_inbox_pending ON receipt_inbox (org_id, received_at, id) WHERE processed_at IS NULL;
CREATE INDEX receipt_inbox_retention ON receipt_inbox (org_id, processed_at, id) WHERE processed_at IS NOT NULL;

CREATE TABLE release_placement_states (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    placement_id uuid NOT NULL,
    active_revision_id uuid,
    last_healthy_revision_id uuid,
    PRIMARY KEY (org_id, placement_id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, placement_id)
        REFERENCES placements (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, active_revision_id)
        REFERENCES revisions (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, last_healthy_revision_id)
        REFERENCES revisions (org_id, project_id, environment_id, application_id, id)
);

CREATE TABLE trigger_observations (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    source_id uuid NOT NULL,
    delivery_id uuid,
    source_ref text NOT NULL CHECK (length(source_ref) BETWEEN 1 AND 255),
    transition_no generation_no NOT NULL,
    observed_sha text NOT NULL CHECK (observed_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    observed_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, source_id, source_ref, transition_no),
    FOREIGN KEY (org_id, source_id) REFERENCES source_connections (org_id, id)
);

CREATE TABLE trigger_observation_heads (
    org_id uuid NOT NULL,
    source_id uuid NOT NULL,
    source_ref text NOT NULL,
    head_sha text CHECK (head_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    transition_no generation_no,
    lookup_fence_no seq_no NOT NULL DEFAULT 0,
    lookup_expires_at timestamptz,
    lookup_pending boolean NOT NULL DEFAULT false,
    accepted_etag text,
    PRIMARY KEY (org_id, source_id, source_ref),
    FOREIGN KEY (org_id, source_id) REFERENCES source_connections (org_id, id),
    FOREIGN KEY (org_id, source_id, source_ref, transition_no)
        REFERENCES trigger_observations (org_id, source_id, source_ref, transition_no),
    CHECK (length(source_ref) BETWEEN 1 AND 255),
    CONSTRAINT trigger_head_observation_pair CHECK ((head_sha IS NULL) = (transition_no IS NULL)),
    CONSTRAINT trigger_head_etag_observed CHECK (accepted_etag IS NULL OR transition_no IS NOT NULL),
    CONSTRAINT trigger_head_fence_active CHECK (lookup_expires_at IS NULL OR lookup_fence_no > 0)
);

CREATE TABLE verified_builder_evidence (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    source_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    step_no integer NOT NULL,
    sequence_no generation_no NOT NULL,
    receipt_phase text NOT NULL DEFAULT 'Completed' CHECK (receipt_phase = 'Completed'),
    approved_ref text NOT NULL,
    verified_commit text NOT NULL CHECK (verified_commit ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    image_digest sha256_digest NOT NULL,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, source_id) REFERENCES source_connections (org_id, id),
    FOREIGN KEY (org_id, operation_id, step_no, sequence_no, receipt_phase)
        REFERENCES work_receipts (org_id, operation_id, step_no, sequence_no, phase)
);

ALTER TABLE scheduled_actions ADD COLUMN id uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD UNIQUE (org_id, id);
ALTER TABLE operations
    ADD COLUMN trigger_ref uuid,
    ADD COLUMN schedule_ref uuid,
    ADD COLUMN confirmed_revision_ref uuid,
    ADD FOREIGN KEY (org_id, trigger_ref) REFERENCES trigger_observations (org_id, id),
    ADD FOREIGN KEY (org_id, schedule_ref) REFERENCES scheduled_actions (org_id, id),
    ADD FOREIGN KEY (org_id, project_id, environment_id, subject_id, confirmed_revision_ref)
        REFERENCES revisions (org_id, project_id, environment_id, application_id, id),
    ADD CHECK (CASE authority
        WHEN 'managed' THEN num_nonnulls(trigger_ref, schedule_ref, confirmed_revision_ref) = 0
        WHEN 'github-trigger' THEN trigger_ref = authority_ref AND trigger_ref IS NOT NULL
            AND schedule_ref IS NULL AND confirmed_revision_ref IS NULL AND action = 'planAppDeploy'
        WHEN 'backup-scheduler' THEN schedule_ref = authority_ref AND schedule_ref IS NOT NULL
            AND trigger_ref IS NULL AND confirmed_revision_ref IS NULL AND action = 'planBackupCreate'
        WHEN 'controller' THEN confirmed_revision_ref = authority_ref AND confirmed_revision_ref IS NOT NULL
            AND scope_kind = 'environment' AND trigger_ref IS NULL AND schedule_ref IS NULL AND action = 'reconcile'
        ELSE false END);
CREATE UNIQUE INDEX operations_trigger_subject ON operations (org_id, trigger_ref, subject_id)
    WHERE trigger_ref IS NOT NULL;
ALTER TABLE revisions ADD COLUMN origin_operation_id uuid NOT NULL,
    ADD COLUMN origin_plan_id uuid NOT NULL,
    ADD COLUMN verified_build_ref uuid,
    ADD FOREIGN KEY (org_id, origin_operation_id) REFERENCES operation_authorizations (org_id, operation_id),
    ADD FOREIGN KEY (org_id, origin_operation_id, origin_plan_id, application_id)
        REFERENCES operations (org_id, id, plan_id, subject_id),
    ADD FOREIGN KEY (org_id, verified_build_ref) REFERENCES verified_builder_evidence (org_id, id);

-- +goose StatementBegin
CREATE FUNCTION recovery_checkpoint_subject_valid(kind text, subject text, installation uuid)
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
REVOKE ALL ON FUNCTION recovery_checkpoint_subject_valid(text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION recovery_checkpoint_subject_valid(text, text, uuid) TO codename_signer, codename_recovery;

CREATE TABLE recovery_checkpoint_entries (
    installation_id uuid NOT NULL REFERENCES installations (id),
    sequence seq_no NOT NULL,
    trust_generation generation_no NOT NULL,
    event_kind text NOT NULL CHECK (event_kind IN ('token-revoked','session-revoked','certificate-revoked','provider-revoked','account-disabled','account-deleted','role-removed','trust-advanced','destination-moved')),
    subject_ref text NOT NULL CHECK (codename.recovery_checkpoint_subject_valid(event_kind, subject_ref, installation_id)),
    occurred_at timestamptz NOT NULL,
    previous_digest sha256_digest NOT NULL,
    entry_digest sha256_digest NOT NULL,
    key_id text NOT NULL,
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    PRIMARY KEY (installation_id, sequence),
    FOREIGN KEY (installation_id, key_id) REFERENCES trust_keys (installation_id, key_id)
);

CREATE TABLE recovery_checkpoint_destinations (
    installation_id uuid PRIMARY KEY REFERENCES installations (id),
    endpoint text NOT NULL,
    bucket text NOT NULL,
    org_id uuid NOT NULL,
    verified_at timestamptz,
    credential_generation generation_no NOT NULL,
    FOREIGN KEY (installation_id, org_id) REFERENCES organizations (installation_id, id)
);

CREATE TABLE recovery_states (
    installation_id uuid PRIMARY KEY REFERENCES installations (id),
    cause text NOT NULL CHECK (cause IN ('restore', 'cp-history-regressed')),
    stage text NOT NULL CHECK (stage IN ('awaiting-checkpoint', 'checkpoint-unavailable', 'awaiting-fence',
        'awaiting-administrator', 'awaiting-nodes', 'awaiting-providers', 'awaiting-unlock', 'unlocked')),
    trust_generation generation_no NOT NULL,
    floor_generation generation_no NOT NULL,
    checkpoint_sequence generation_no,
    checkpoint_generation generation_no,
    checkpoint_digest sha256_digest,
    emergency boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (num_nonnulls(checkpoint_sequence, checkpoint_generation, checkpoint_digest) IN (0, 3))
);

CREATE TABLE recovery_targets (
    installation_id uuid NOT NULL,
    target_kind text NOT NULL CHECK (target_kind IN ('node', 'provider')),
    org_id uuid NOT NULL,
    target_id uuid NOT NULL,
    marked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    excluded_at timestamptz,
    exclusion_reason text,
    PRIMARY KEY (installation_id, target_kind, org_id, target_id),
    FOREIGN KEY (installation_id, org_id) REFERENCES organizations (installation_id, id) ON DELETE CASCADE,
    CHECK ((excluded_at IS NULL) = (exclusion_reason IS NULL)),
    CHECK (exclusion_reason IS NULL OR length(btrim(exclusion_reason)) BETWEEN 1 AND 200),
    CHECK (excluded_at IS NULL OR excluded_at >= marked_at)
);
-- 릴리스 명령의 v0.3 승격 전에는 이 내부 저장 계약만 둔다.
CREATE TABLE release_command_runs (
    org_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    application_id uuid NOT NULL,
    revision_id uuid NOT NULL,
    placement_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    run_no generation_no NOT NULL,
    run_id uuid NOT NULL UNIQUE,
    command_digest sha256_digest NOT NULL,
    idempotent boolean NOT NULL DEFAULT false,
    phase text NOT NULL DEFAULT 'Pending' CHECK (phase IN ('Pending', 'Succeeded', 'Failed', 'ResultUnknown')),
    PRIMARY KEY (org_id, application_id, revision_id, run_no),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, revision_id)
        REFERENCES revisions (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, project_id, environment_id, application_id, placement_id)
        REFERENCES placements (org_id, project_id, environment_id, application_id, id),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id)
);

-- 탐색·업무 역할은 분리된 로그인에서 이 트랜잭션 문맥만 설정한다.
-- +goose StatementBegin
CREATE FUNCTION tenant_org() RETURNS uuid
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog
AS $$ SELECT NULLIF(current_setting('app.org_id', true), '')::uuid $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION tenant_subject() RETURNS uuid
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog
AS $$ SELECT NULLIF(current_setting('app.subject_id', true), '')::uuid $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION local_installation() RETURNS uuid
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog
AS $$ SELECT NULLIF(current_setting('app.installation_id', true), '')::uuid $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION tenant_org(), tenant_subject(), local_installation() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_org(), tenant_subject(), local_installation()
    TO codename_gateway, codename_api, codename_worker, codename_signer, codename_recovery;

-- REST-E 작업 접수와 R2 등록·교체의 저장 계약이다.
ALTER TABLE agent_certificates
    ADD COLUMN activated_at timestamptz,
    ADD COLUMN overlap_until timestamptz;

ALTER TABLE agent_certificates
    ALTER COLUMN activated_at SET DEFAULT now(),
    ADD CONSTRAINT agent_certificate_activation_order
        CHECK (activated_at IS NULL OR activated_at >= issued_at),
    ADD CONSTRAINT agent_certificate_overlap_order
        CHECK (overlap_until IS NULL OR
            (activated_at IS NOT NULL AND overlap_until >= activated_at AND overlap_until <= expires_at));

GRANT UPDATE (activated_at, overlap_until) ON agent_certificates TO codename_signer;

CREATE TABLE agent_replacement_approvals (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    agent_id uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('rotate', 'return')),
    enrollment_generation generation_no NOT NULL,
    trust_generation generation_no NOT NULL,
    previous_certificate sha256_digest NOT NULL,
    previous_key_id sha256_digest NOT NULL,
    new_key_id sha256_digest NOT NULL CHECK (new_key_id <> previous_key_id),
    csr_digest sha256_digest,
    intent_digest sha256_digest NOT NULL,
    approver_id uuid NOT NULL,
    approver_session_id uuid NOT NULL,
    mfa_challenge_id uuid NOT NULL UNIQUE REFERENCES mfa_consumptions (challenge_id),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id),
    FOREIGN KEY (org_id, approver_id) REFERENCES memberships (org_id, user_id),
    FOREIGN KEY (approver_session_id, approver_id) REFERENCES human_sessions (id, user_id),
    FOREIGN KEY (mfa_challenge_id, approver_session_id) REFERENCES step_up_challenges (id, session_id),
    CHECK ((purpose = 'return') = (csr_digest IS NOT NULL))
);
CREATE INDEX agent_replacement_live ON agent_replacement_approvals
    (org_id, agent_id, purpose, expires_at) WHERE consumed_at IS NULL AND revoked_at IS NULL;

ALTER TABLE agent_replacement_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_replacement_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_replacement_scope ON agent_replacement_approvals TO codename_api, codename_signer
    USING (org_id = codename.tenant_org()) WITH CHECK (org_id = codename.tenant_org());
GRANT SELECT ON agent_replacement_approvals TO codename_api, codename_signer;
GRANT INSERT (org_id, id, agent_id, purpose, enrollment_generation, trust_generation, previous_certificate,
    previous_key_id, new_key_id, csr_digest, intent_digest, approver_id, approver_session_id, mfa_challenge_id, expires_at),
    UPDATE (revoked_at) ON agent_replacement_approvals TO codename_api;
GRANT UPDATE (consumed_at) ON agent_replacement_approvals TO codename_signer;

ALTER TABLE agent_return_challenges
    ADD COLUMN purpose text CHECK (purpose IN ('rotate', 'return')),
    ADD COLUMN challenge_nonce bytea CHECK (octet_length(challenge_nonce) = 32),
    ADD COLUMN bound_identity_key bytea CHECK (octet_length(bound_identity_key) = 32),
    ADD COLUMN bound_certificate sha256_digest,
    ADD COLUMN bound_key_id sha256_digest,
    ADD COLUMN bound_enrollment_generation generation_no,
    ADD COLUMN bound_trust_generation generation_no,
    ADD COLUMN approval_id uuid,
    ADD COLUMN approval_mfa uuid,
    ADD COLUMN result_csr_digest sha256_digest,
    ADD FOREIGN KEY (org_id, approval_id) REFERENCES agent_replacement_approvals (org_id, id),
    ADD CHECK (purpose IS NULL OR (challenge_nonce IS NOT NULL AND bound_identity_key IS NOT NULL
        AND bound_certificate IS NOT NULL AND bound_key_id IS NOT NULL
        AND bound_enrollment_generation IS NOT NULL AND bound_trust_generation IS NOT NULL));
GRANT UPDATE (delivery_public_key) ON agents TO codename_signer;

ALTER TABLE enrollments ADD COLUMN issued_at timestamptz;
ALTER TABLE enrollments ALTER COLUMN issued_at SET DEFAULT now();
GRANT SELECT (issued_at) ON enrollments TO codename_signer;
GRANT SELECT (installation_id) ON organizations TO codename_signer;
GRANT SELECT ON enrollment_token_index TO codename_signer;

ALTER TABLE enrollment_decisions ADD COLUMN approver_session_id uuid
    DEFAULT NULLIF(current_setting('app.session_id',true),'')::uuid;
ALTER TABLE enrollment_decisions ADD FOREIGN KEY (mfa_challenge_id,approver_session_id)
    REFERENCES step_up_challenges (id,session_id);

CREATE TABLE agent_enrollment_challenges (
    org_id uuid NOT NULL,
    enrollment_id uuid NOT NULL,
    id uuid NOT NULL,
    nonce bytea NOT NULL CHECK (octet_length(nonce)=32),
    nonce_mac sha256_digest NOT NULL,
    csr_digest sha256_digest NOT NULL,
    identity_key bytea NOT NULL CHECK (octet_length(identity_key)=32),
    token_digest sha256_digest NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    PRIMARY KEY (org_id,enrollment_id,id),
    FOREIGN KEY (org_id,enrollment_id) REFERENCES enrollments (org_id,id) ON DELETE CASCADE
);
ALTER TABLE agent_enrollment_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_enrollment_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY enrollment_challenge_scope ON agent_enrollment_challenges TO codename_signer
    USING (org_id=codename.tenant_org()) WITH CHECK (org_id=codename.tenant_org());
GRANT SELECT, INSERT, UPDATE (consumed_at) ON agent_enrollment_challenges TO codename_signer;

ALTER TABLE mfa_consumptions
    ADD COLUMN action text CHECK (length(action) BETWEEN 1 AND 96),
    ADD COLUMN action_intent_digest sha256_digest,
    ADD CHECK ((action IS NULL) = (action_intent_digest IS NULL));

ALTER TABLE tunnels ADD UNIQUE (org_id, name);
GRANT INSERT (name), UPDATE (updated_at) ON tunnels TO codename_api;

CREATE TABLE provider_tunnel_work (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    tunnel_id uuid NOT NULL,
    account_id uuid NOT NULL,
    account_generation generation_no NOT NULL,
    tunnel_generation generation_no NOT NULL,
    compromised boolean NOT NULL DEFAULT false,
    connections_retired boolean NOT NULL DEFAULT false,
    previous_version_id uuid,
    material jsonb CHECK (material IS NULL OR jsonb_typeof(material)='object'),
    PRIMARY KEY (org_id,operation_id),
    FOREIGN KEY (org_id,operation_id) REFERENCES operations (org_id,id),
    FOREIGN KEY (org_id,account_id) REFERENCES provider_accounts (org_id,id)
);
ALTER TABLE provider_tunnel_work ENABLE ROW LEVEL SECURITY;
ALTER TABLE provider_tunnel_work FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON provider_tunnel_work TO codename_api,codename_worker
    USING (org_id=codename.tenant_org()) WITH CHECK (org_id=codename.tenant_org());
GRANT SELECT, INSERT ON provider_tunnel_work TO codename_api;
GRANT SELECT ON provider_tunnel_work TO codename_worker;
GRANT UPDATE (connections_retired) ON provider_tunnel_work TO codename_worker;

CREATE TABLE provider_tailnet_work (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    server_id uuid NOT NULL,
    account_id uuid NOT NULL,
    account_generation generation_no NOT NULL,
    server_generation generation_no NOT NULL,
    material jsonb NOT NULL CHECK (jsonb_typeof(material)='object'),
    PRIMARY KEY (org_id,operation_id),
    FOREIGN KEY (org_id,operation_id) REFERENCES operations (org_id,id),
    FOREIGN KEY (org_id,server_id) REFERENCES servers (org_id,id),
    FOREIGN KEY (org_id,account_id) REFERENCES provider_accounts (org_id,id)
);
COMMENT ON COLUMN provider_tailnet_work.material IS
    '승인 입력과 비밀 아닌 실행 문맥만 저장한다. 발급 비밀은 tailnet_join_material.token_version_id에 결속한 암호문으로만 보존한다.';

CREATE TABLE tailnet_join_admissions (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    server_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    admission_id uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (org_id,operation_id),
    FOREIGN KEY (org_id,operation_id) REFERENCES operations (org_id,id),
    FOREIGN KEY (org_id,server_id) REFERENCES servers (org_id,id)
);
ALTER TABLE provider_tailnet_work ENABLE ROW LEVEL SECURITY;
ALTER TABLE provider_tailnet_work FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON provider_tailnet_work TO codename_api,codename_worker
    USING (org_id=codename.tenant_org()) WITH CHECK (org_id=codename.tenant_org());
ALTER TABLE tailnet_join_admissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tailnet_join_admissions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON tailnet_join_admissions TO codename_api,codename_worker
    USING (org_id=codename.tenant_org()) WITH CHECK (org_id=codename.tenant_org());
GRANT SELECT, INSERT ON provider_tailnet_work,tailnet_join_admissions TO codename_api;
GRANT SELECT ON provider_tailnet_work,tailnet_join_admissions TO codename_worker;
GRANT SELECT (org_id,operation_id,server_id,expires_at,claimed_at)
    ON tailnet_join_material TO codename_api;

ALTER TABLE placements ADD COLUMN archived_at timestamptz;
ALTER TABLE services ADD COLUMN archived_at timestamptz;

GRANT DELETE ON service_volume_mounts TO codename_api;
CREATE POLICY spec_mount_remove ON service_volume_mounts AS RESTRICTIVE FOR DELETE TO codename_api
USING (EXISTS (
    SELECT FROM operations o JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
    WHERE (o.org_id,o.project_id,o.environment_id)=(service_volume_mounts.org_id,service_volume_mounts.project_id,service_volume_mounts.environment_id)
      AND o.id::text=current_setting('app.spec_operation',true)
      AND o.actor_id=codename.tenant_subject() AND o.action IN ('planSpecApply','planImportBundle') AND p.phase='Applied'
));

CREATE TABLE spec_route_work (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    step_no integer NOT NULL CHECK (step_no BETWEEN 1 AND 50),
    route_id uuid NOT NULL,
    route_generation generation_no NOT NULL,
    desired jsonb NOT NULL CHECK (jsonb_typeof(desired)='object'),
    PRIMARY KEY (org_id,operation_id,step_no),
    UNIQUE (org_id,operation_id,route_id),
    FOREIGN KEY (org_id,operation_id) REFERENCES operations (org_id,id)
);
ALTER TABLE spec_route_work ENABLE ROW LEVEL SECURITY;
ALTER TABLE spec_route_work FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON spec_route_work TO codename_api,codename_worker
    USING (org_id=codename.tenant_org()) WITH CHECK (org_id=codename.tenant_org());
GRANT SELECT, INSERT ON spec_route_work TO codename_api;
GRANT SELECT ON spec_route_work TO codename_worker;

ALTER TABLE operation_steps
    ADD COLUMN provider_attempt integer,
    ADD CONSTRAINT provider_attempt_fence CHECK (
        (provider_attempt IS NULL)=(provider_attempt_started_at IS NULL)
        AND (provider_attempt IS NULL OR provider_attempt BETWEEN 1 AND attempt)
    );
GRANT UPDATE (provider_attempt) ON operation_steps TO codename_worker;

ALTER TABLE provider_accounts
    ADD COLUMN scope_checked_at timestamptz,
    ADD COLUMN scope_check_outcome text CHECK (scope_check_outcome IN ('verified','rejected','unknown'));

CREATE TABLE provider_account_work (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    account_id uuid NOT NULL,
    account_generation generation_no NOT NULL,
    credential_version_id uuid NOT NULL,
    outcome text CHECK (outcome IN ('verified','rejected','unknown')),
    PRIMARY KEY (org_id,operation_id),
    FOREIGN KEY (org_id,operation_id) REFERENCES operations (org_id,id),
    FOREIGN KEY (org_id,account_id) REFERENCES provider_accounts (org_id,id)
);
ALTER TABLE provider_account_work ENABLE ROW LEVEL SECURITY;
ALTER TABLE provider_account_work FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON provider_account_work TO codename_api,codename_worker
    USING (org_id=codename.tenant_org()) WITH CHECK (org_id=codename.tenant_org());
GRANT SELECT, INSERT, UPDATE (outcome) ON provider_account_work TO codename_api;
GRANT SELECT ON provider_account_work TO codename_worker;

-- +goose StatementBegin
DO $rls$
DECLARE
    table_name text;
BEGIN
    FOR table_name IN
        SELECT c.relname
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        JOIN pg_attribute AS a ON a.attrelid = c.oid
        WHERE n.nspname = 'codename' AND c.relkind = 'r'
            AND a.attname = 'org_id' AND a.attnum > 0 AND NOT a.attisdropped
            AND c.relname NOT IN (
                'api_token_index', 'enrollment_token_index', 'plan_index', 'operation_index',
                'source_hook_index', 'dispatch_organizations', 'recovery_checkpoint_destinations',
                'recovery_targets', 'agent_identity_quarantines',
                'agent_replacement_approvals', 'agent_enrollment_challenges', 'provider_tunnel_work',
                'provider_tailnet_work', 'tailnet_join_admissions', 'spec_route_work', 'provider_account_work'
            )
    LOOP
        EXECUTE format('ALTER TABLE codename.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE codename.%I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format(
            'CREATE POLICY tenant_scope ON codename.%I TO codename_api, codename_worker, codename_signer, codename_recovery
             USING (org_id = codename.tenant_org()) WITH CHECK (org_id = codename.tenant_org())',
            table_name
        );
    END LOOP;
END
$rls$;
-- +goose StatementEnd

ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_organization ON organizations TO codename_api, codename_worker, codename_signer, codename_recovery
    USING (id = codename.tenant_org()) WITH CHECK (id = codename.tenant_org());

ALTER TABLE agent_identity_quarantines ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_identity_quarantines FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON agent_identity_quarantines TO codename_api, codename_signer
    USING (org_id = codename.tenant_org() AND installation_id = codename.local_installation())
    WITH CHECK (org_id = codename.tenant_org() AND installation_id = codename.local_installation());
CREATE POLICY quarantine_record ON agent_identity_quarantines AS RESTRICTIVE FOR INSERT TO codename_signer
    WITH CHECK (released_at IS NULL);
CREATE POLICY quarantine_release_once ON agent_identity_quarantines AS RESTRICTIVE FOR UPDATE TO codename_api
    USING (released_at IS NULL) WITH CHECK (released_at IS NOT NULL);

CREATE POLICY own_membership_lookup ON memberships FOR SELECT TO codename_api
    USING (user_id = codename.tenant_subject() AND revoked_at IS NULL AND codename.tenant_org() IS NULL);

-- +goose StatementBegin
DO $guards$
DECLARE t record;
BEGIN
    FOR t IN SELECT * FROM (VALUES
        ('api_token_index','token_mac::text','app.lookup_mac'),
        ('enrollment_token_index','token_mac::text','app.lookup_mac'),
        ('source_hook_index','hook_id::text','app.lookup_id'),
        ('plan_index','id::text','app.lookup_id'),
        ('operation_index','id::text','app.lookup_id'),
        ('users','id::text','app.subject_id'),
        ('human_sessions','user_id::text','app.subject_id'),
        ('recovery_codes','user_id::text','app.subject_id'),
        ('step_up_challenges','session_id::text','app.session_id'),
        ('mfa_consumptions','session_id::text','app.session_id'),
        ('mfa_challenges','id::text','app.challenge_id'),
        ('bootstrap_tokens','installation_id::text','app.installation_id')
    ) AS x(name, expression, setting)
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t.name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t.name);
        EXECUTE format('CREATE POLICY scoped_lookup ON %I TO codename_api, codename_worker, codename_signer%s
            USING (%s = current_setting(%L, true)) WITH CHECK (%s = current_setting(%L, true))',
            t.name, CASE WHEN t.name = 'users' THEN '' ELSE ', codename_recovery' END,
            t.expression,t.setting,t.expression,t.setting);
    END LOOP;
END
$guards$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $installation_scope$
DECLARE t record;
BEGIN
    FOR t IN SELECT * FROM (VALUES
        ('installations','id'),
        ('dispatch_organizations','installation_id'),
        ('trust_checkpoints','installation_id'),
        ('trust_keys','installation_id')
    ) AS x(name, field)
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t.name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t.name);
        EXECUTE format('CREATE POLICY local_scope ON %I TO codename_api, codename_worker, codename_signer, codename_recovery
            USING (%I = codename.local_installation()) WITH CHECK (%I = codename.local_installation())',
            t.name, t.field, t.field);
    END LOOP;
END
$installation_scope$;
-- +goose StatementEnd
CREATE POLICY token_authority_lookup ON api_tokens FOR SELECT TO codename_api
    USING (codename.tenant_org() IS NULL AND EXISTS (
        SELECT FROM api_token_index AS ix
        WHERE (ix.org_id, ix.token_id) = (api_tokens.org_id, api_tokens.id)
          AND ix.token_mac::text = current_setting('app.lookup_mac', true)));
CREATE POLICY user_login_lookup ON users FOR SELECT TO codename_api
    USING (account_name = current_setting('app.account_name', true)
        AND installation_id::text = current_setting('app.installation_id', true));
-- 등록 토큰의 MAC locator는 API에 두고 signer는 지정한 등록 ID로만 읽는다.
ALTER POLICY scoped_lookup ON enrollment_token_index TO codename_api, codename_worker, codename_recovery;
CREATE POLICY enrollment_id_lookup ON enrollment_token_index FOR SELECT TO codename_signer
    USING (org_id::text = current_setting('app.org_id', true)
        AND enrollment_id::text = current_setting('app.lookup_enrollment', true));

CREATE POLICY recovery_user_scope ON users TO codename_recovery
    USING (installation_id = codename.local_installation())
    WITH CHECK (installation_id = codename.local_installation());
CREATE POLICY recovery_user_disable ON users AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (disabled_at IS NULL) WITH CHECK (disabled_at IS NOT NULL);
CREATE POLICY recovery_membership_revoke ON memberships AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_grant_revoke ON project_grants AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_revoke_once ON api_tokens AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_revoke_once ON agents AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_revoke_once ON agent_certificates AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_revoke_once ON confirmation_tokens AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_revoke_once ON enrollments AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_revoke_once ON human_sessions AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_revoke_once ON agent_sealing_keys AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
-- 재발급 계획 typed_input은 참조만 담는다. 복구 역할은 secret_payloads를 읽지 못한다.
GRANT SELECT (org_id, plan_id, plan_digest, action, trust_generation, phase) ON operations TO codename_recovery;
GRANT SELECT (org_id, id, plan_digest, action, trust_generation, typed_input) ON change_plans TO codename_recovery;

CREATE POLICY recovery_provider_operations ON operations AS RESTRICTIVE FOR SELECT TO codename_recovery
    USING (action = 'recovery-provider-reissue' AND EXISTS (SELECT FROM recovery_states r
        WHERE r.stage = 'awaiting-providers' AND r.trust_generation = operations.trust_generation));
CREATE POLICY recovery_provider_plans ON change_plans AS RESTRICTIVE FOR SELECT TO codename_recovery
    USING (action = 'recovery-provider-reissue' AND EXISTS (SELECT FROM recovery_states r
        WHERE r.stage = 'awaiting-providers' AND r.trust_generation = change_plans.trust_generation)
        AND EXISTS (SELECT FROM recovery_targets t WHERE t.org_id = change_plans.org_id AND t.target_kind = 'provider'
            AND t.target_id::text = change_plans.typed_input#>>'{providerMaterial,account}'));

GRANT SELECT (credential_version_id) ON provider_accounts TO codename_recovery;
GRANT SELECT (org_id, id, revoked_at), UPDATE (revoked_at) ON secret_versions TO codename_recovery;

CREATE POLICY recovery_emergency_material_read ON secret_versions AS RESTRICTIVE FOR SELECT TO codename_recovery
    USING (EXISTS (SELECT FROM recovery_states WHERE stage = 'checkpoint-unavailable')
        AND EXISTS (SELECT FROM provider_accounts a WHERE a.org_id = secret_versions.org_id
            AND a.credential_version_id = secret_versions.id));

CREATE POLICY recovery_emergency_material_revocation ON secret_versions AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (EXISTS (SELECT FROM recovery_states WHERE stage = 'checkpoint-unavailable')
        AND EXISTS (SELECT FROM provider_accounts a WHERE a.org_id = secret_versions.org_id
            AND a.credential_version_id = secret_versions.id))
    WITH CHECK (revoked_at IS NOT NULL
        AND EXISTS (SELECT FROM recovery_states WHERE stage = 'checkpoint-unavailable')
        AND EXISTS (SELECT FROM provider_accounts a WHERE a.org_id = secret_versions.org_id
            AND a.credential_version_id = secret_versions.id));

CREATE POLICY recovery_revoke_once ON secret_versions AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_deactivate_only ON provider_accounts AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (true) WITH CHECK (NOT active);
CREATE POLICY session_token_lookup ON human_sessions FOR SELECT TO codename_api
    USING (session_mac::text = current_setting('app.lookup_mac', true));
CREATE POLICY login_challenge_lookup ON mfa_challenges FOR SELECT TO codename_api
    USING (challenge_mac::text = current_setting('app.lookup_mac', true));
CREATE POLICY recovery_session_scope ON human_sessions TO codename_recovery
    USING (current_setting('app.installation_id', true) <> '')
    WITH CHECK (current_setting('app.installation_id', true) <> '');
CREATE POLICY installation_owner_lookup ON installation_owners FOR SELECT TO codename_api, codename_worker, codename_signer, codename_recovery
    USING (installation_id::text = current_setting('app.installation_id', true));
CREATE POLICY host_admin_insert ON host_reservations FOR INSERT TO codename_recovery
    WITH CHECK (installation_id = codename.local_installation()
        AND org_id IS NULL AND reservation_kind IN ('management','reserved'));
CREATE POLICY inbox_insert ON receipt_inbox FOR INSERT TO codename_gateway
    WITH CHECK (org_id = codename.tenant_org());
CREATE POLICY inbox_mark_processed ON receipt_inbox AS RESTRICTIVE FOR UPDATE TO codename_worker
    USING (processed_at IS NULL) WITH CHECK (processed_at = now());
CREATE POLICY inbox_retention ON receipt_inbox AS RESTRICTIVE FOR DELETE TO codename_worker
    USING (processed_at < now() - interval '24 hours');
CREATE POLICY webhook_mark_processed ON webhook_deliveries AS RESTRICTIVE FOR UPDATE TO codename_worker
    USING (processed_at IS NULL) WITH CHECK (processed_at = now());
CREATE POLICY webhook_retire ON webhook_deliveries AS RESTRICTIVE FOR DELETE TO codename_worker
    USING (processed_at < now() - interval '7 days');
CREATE POLICY tunnel_apply_insert ON tunnels AS RESTRICTIVE FOR INSERT TO codename_api
    WITH CHECK (phase = 'Pending' AND delete_operation_id IS NULL);
CREATE POLICY tunnel_finalize ON tunnels AS RESTRICTIVE FOR DELETE TO codename_api
    USING (delete_operation_id IS NOT NULL AND phase = 'Deleted');
CREATE POLICY route_finalize ON routes AS RESTRICTIVE FOR DELETE TO codename_api
    USING (pending_change = 'delete' OR (pending_change IS NULL AND dns_mode = 'manual' AND exposure_mode = 'edge'));
CREATE POLICY dns_retire ON dns_records AS RESTRICTIVE FOR DELETE TO codename_worker
    USING (EXISTS (SELECT FROM routes
        WHERE routes.org_id = dns_records.org_id AND routes.id = dns_records.route_id
            AND routes.pending_operation_id IS NOT NULL));
CREATE POLICY route_dns_challenge_rotate ON route_dns_challenges AS RESTRICTIVE FOR UPDATE TO codename_api
    USING (expires_at <= now()) WITH CHECK (issued_at = now());
CREATE POLICY stage_plan_scope ON staged_secret_values AS RESTRICTIVE TO codename_api
    USING (plan_id::text = current_setting('app.stage_plan_id', true))
    WITH CHECK (plan_id::text = current_setting('app.stage_plan_id', true));
CREATE POLICY stage_consume ON staged_secret_values AS RESTRICTIVE FOR UPDATE TO codename_api
    USING (consumed_at IS NULL AND expires_at > now()) WITH CHECK (consumed_at = now());
CREATE POLICY stage_retention ON staged_secret_values AS RESTRICTIVE FOR DELETE TO codename_worker
    USING (consumed_at IS NULL AND expires_at <= now());
CREATE POLICY history_lock_set ON installations AS RESTRICTIVE FOR UPDATE TO codename_signer
    WITH CHECK (issuance_locked AND issuance_lock_reason = 'cp-history-regressed');
GRANT INSERT (org_id, frame) ON receipt_inbox TO codename_gateway;
GRANT SELECT, UPDATE (processed_at), DELETE ON receipt_inbox TO codename_worker;
GRANT SELECT ON receipt_inbox TO codename_signer;

-- 전역 인덱스는 필요한 열뿐이며 DDL 소유권과 원격 DB 로그인을 부여하지 않는다.
GRANT SELECT, INSERT, DELETE ON api_token_index, plan_index, operation_index, enrollment_token_index TO codename_api;
GRANT SELECT ON source_hook_index TO codename_api;
GRANT INSERT ON source_hook_index TO codename_api;
GRANT SELECT, INSERT, UPDATE ON dispatch_organizations TO codename_worker;
GRANT INSERT (org_id, installation_id, next_check_at), UPDATE (next_check_at) ON dispatch_organizations TO codename_api;
GRANT SELECT (org_id, next_check_at) ON dispatch_organizations TO codename_api;

GRANT SELECT ON installation_owners TO codename_api, codename_worker, codename_signer, codename_recovery;
GRANT INSERT ON installation_owners TO codename_api;
GRANT SELECT ON installations TO codename_api, codename_worker, codename_signer, codename_recovery;
GRANT UPDATE (bootstrapped_at) ON installations TO codename_api;
GRANT UPDATE (issuance_locked, issuance_lock_reason) ON installations TO codename_signer;
GRANT UPDATE (trust_generation, issuance_locked, issuance_lock_reason, revocation_sequence, policy_generation) ON installations TO codename_recovery;
GRANT INSERT ON installations, trust_checkpoints, trust_keys TO codename_recovery;
GRANT SELECT ON trust_checkpoints, trust_keys TO codename_worker, codename_signer, codename_recovery;
GRANT INSERT ON installation_audit TO codename_api, codename_worker, codename_signer, codename_recovery;
GRANT SELECT, UPDATE ON bootstrap_tokens TO codename_api;
GRANT SELECT, INSERT, UPDATE ON bootstrap_tokens TO codename_recovery;
ALTER TABLE authentication_summary_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE authentication_summary_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY authentication_summary_installation ON authentication_summary_runs TO codename_api
    USING (installation_id = codename.local_installation())
    WITH CHECK (installation_id = codename.local_installation());
GRANT SELECT, INSERT, DELETE ON authentication_summary_runs TO codename_api;
GRANT SELECT, INSERT, UPDATE ON users, mfa_challenges, recovery_codes, human_sessions, step_up_challenges TO codename_api;
GRANT SELECT (id, credential_generation, disabled_at) ON users TO codename_worker;
GRANT SELECT (id, installation_id, disabled_at), UPDATE (disabled_at) ON users TO codename_recovery;
GRANT SELECT (org_id, user_id, revoked_at), UPDATE (revoked_at) ON memberships TO codename_recovery;
GRANT SELECT (org_id, project_id, user_id, revoked_at), UPDATE (revoked_at) ON project_grants TO codename_recovery;
GRANT SELECT (id, user_id, expires_at, revoked_at, trust_generation, credential_generation) ON human_sessions TO codename_worker;
GRANT SELECT (id, user_id, revoked_at) ON human_sessions TO codename_recovery;
GRANT UPDATE (revoked_at) ON human_sessions TO codename_recovery;
GRANT USAGE ON SEQUENCE installation_audit_id_seq TO codename_api, codename_worker, codename_signer, codename_recovery;

GRANT SELECT ON organizations, memberships, projects, environments, project_grants, servers, clusters, cluster_bindings,
    targets, agents, enrollments, agent_certificates, revocations, placement_groups, placement_group_targets, placement_group_grants,
    build_pools, build_pool_members, applications, artifact_submissions, services, service_volume_mounts, volume_claims, placements,
    assignments, revisions, revision_artifacts, revision_secrets, releases, release_placements, release_target_states,
    routes, route_groups, dns_records, provider_accounts, provider_zones, provider_tailnet_tags, tunnels,
    secret_refs, secret_versions, source_connections, registry_accounts, backup_policies, backup_destinations, backups,
    backup_verifications, change_plans, operations, approvals, domain_events, audit_events, logs, log_gaps, notification_channels,
    notification_deliveries, resource_observations
    TO codename_api;
GRANT INSERT ON organizations, memberships TO codename_api;
GRANT UPDATE (ai_write_disabled, policy_generation, updated_at, operation_acceptance_sequence) ON organizations TO codename_api;
GRANT UPDATE (revoked_at) ON memberships TO codename_api;
GRANT SELECT, INSERT, UPDATE ON decision_replays, idempotency_keys, rate_buckets TO codename_api;
GRANT SELECT, INSERT, UPDATE (revoked_at) ON api_tokens TO codename_api;
GRANT SELECT, INSERT ON confirmation_tokens TO codename_api;
GRANT INSERT ON confirmation_consumptions, mfa_consumptions TO codename_api;
GRANT SELECT ON confirmation_consumptions, mfa_consumptions TO codename_worker, codename_signer;
GRANT SELECT, INSERT, DELETE ON pending_ai_approval_slots TO codename_api;
GRANT UPDATE (revoked_at) ON confirmation_tokens TO codename_api;
GRANT INSERT ON change_plans, approvals, operations, operation_authorizations, outbox, audit_events, enrollments TO codename_api;
GRANT UPDATE (phase, stale_reason, stale_at) ON change_plans TO codename_api;
GRANT UPDATE (phase, decided_at, decided_by, mfa_at, mfa_challenge_id) ON approvals TO codename_api;
GRANT UPDATE (phase, generation, request_approved_by, request_approved_at) ON enrollments TO codename_api;
GRANT SELECT (org_id, plan_id, id, key_id, ciphertext, request_mac, expires_at, consumed_at),
    INSERT (org_id, plan_id, id, key_id, ciphertext, request_mac, expires_at),
    UPDATE (consumed_at, key_id, ciphertext)
    ON staged_secret_values TO codename_api;
GRANT INSERT ON secret_payloads TO codename_api;

GRANT SELECT ON organizations, memberships, project_grants, approvals, change_plans, domain_events TO codename_worker;
GRANT SELECT (org_id, id, project_id, environment_id, application_id, issued_by, kind, scope_names,
    max_risk, toolsets, credential_generation, trust_generation, expires_at, revoked_at)
    ON api_tokens TO codename_worker, codename_signer;
GRANT SELECT (org_id, id, project_id, environment_id, issued_by, risk_level, max_changes, plan_id, plan_digest,
    trust_generation, policy_generation, expires_at, revoked_at)
    ON confirmation_tokens TO codename_worker, codename_signer;
GRANT INSERT ON domain_events, audit_events, step_signing_intents, work_receipts TO codename_worker;
GRANT SELECT ON step_signing_intents, signed_envelopes, work_receipts TO codename_worker;

GRANT SELECT, INSERT, UPDATE ON runtime_reservations,
    release_target_states, resource_fences, dns_records,
    backups, backup_verifications,
    logs, log_spool_offsets, log_gaps, notification_deliveries, resource_observations
    TO codename_worker;
GRANT SELECT, INSERT, UPDATE (observed_at, retired_at) ON assignments TO codename_worker;
GRANT SELECT, UPDATE (claimed_at) ON tailnet_join_material TO codename_worker;
GRANT INSERT (org_id, id, server_id, account_id, operation_id, token_version_id, expires_at)
    ON tailnet_join_material TO codename_api;
GRANT SELECT ON projects, environments, servers, clusters, cluster_bindings, targets,
    placement_groups, placement_group_targets, placement_group_grants, build_pools, build_pool_members,
    cluster_namespace_reservations, services, service_volume_mounts, volume_claims, placements,
    host_reservations, provider_accounts, provider_zones, provider_tailnet_tags,
    secret_refs, secret_versions, secret_payloads, notification_channels,
    tunnels, backup_destinations TO codename_worker;
GRANT SELECT, INSERT ON operation_steps TO codename_worker;
GRANT UPDATE (attempt, lease_holder, lease_fence, lease_expires_at, completed_at, provider_attempt_started_at)
    ON operation_steps TO codename_worker;
GRANT UPDATE (remote_id, observed_generation, phase, connector_count, last_checked_at) ON tunnels TO codename_worker;
GRANT UPDATE (checked_at) ON backup_destinations TO codename_worker;
GRANT UPDATE (isolation_degraded) ON servers TO codename_worker;
GRANT SELECT (org_id, plan_id, id, expires_at, consumed_at) ON staged_secret_values TO codename_worker;
GRANT SELECT ON outbox TO codename_worker;
GRANT UPDATE (published_at) ON outbox TO codename_worker;
GRANT SELECT ON operation_steps, release_command_runs TO codename_api;
GRANT SELECT ON operations TO codename_worker;
GRANT UPDATE (phase, reason, failure_class, retry_at, finished_at) ON operations TO codename_worker;
GRANT UPDATE (release_id, cancel_requested_at) ON operations TO codename_api;
GRANT SELECT ON revisions, revision_artifacts, revision_secrets, applications, agents, source_connections,
    registry_accounts, backup_policies,
    agent_progress_checkpoints, webhook_deliveries, scheduled_actions, revocations TO codename_worker;
GRANT INSERT ON release_placements TO codename_api;
GRANT INSERT (org_id, project_id, environment_id, application_id, id, registry_id, digest, source_sha, platforms)
    ON artifact_submissions TO codename_api;
GRANT UPDATE (last_seen_at) ON agents TO codename_worker;
GRANT INSERT, UPDATE ON applications, routes, route_groups, projects, environments, servers, clusters, cluster_bindings,
    targets, placement_groups, placement_group_targets, placement_group_grants, build_pools, build_pool_members,
    cluster_namespace_reservations, services, service_volume_mounts, volume_claims, placements,
    provider_accounts, provider_zones, provider_tailnet_tags, secret_refs, secret_versions, notification_channels,
    source_connections, registry_accounts, backup_policies TO codename_api;
GRANT INSERT (org_id, id, group_id, account_id, runtime, provider_type, connector_purpose, generation, phase),
    UPDATE (group_id, account_id, runtime, provider_type, connector_purpose, generation, connector_version_id, delete_operation_id)
    ON tunnels TO codename_api;
GRANT INSERT (org_id, id, installation_id, name, endpoint, bucket, prefix, credential_version_id, credential_purpose, generation),
    UPDATE (name, endpoint, bucket, prefix, credential_version_id, credential_purpose, generation)
    ON backup_destinations TO codename_api;
GRANT SELECT (org_id, cluster_id, cluster_identity, namespace, environment_id) ON cluster_namespace_reservations TO codename_api;
GRANT SELECT (org_id, route_id, host), INSERT, DELETE ON host_reservations TO codename_api;
GRANT SELECT, INSERT, UPDATE (token, issued_at, expires_at), DELETE ON route_dns_challenges TO codename_api;
GRANT DELETE ON tunnels, routes, route_groups TO codename_api;
GRANT SELECT, INSERT ON releases TO codename_api;
GRANT SELECT ON releases, routes, route_groups TO codename_worker;
GRANT UPDATE (active_revision_id, previous_healthy_revision_id, observed_generation, phase) ON releases TO codename_worker;
GRANT UPDATE (observed_generation, last_probe_at, certificate_expires_at, tls_termination) ON routes TO codename_worker;
GRANT INSERT ON revisions, revision_artifacts, revision_secrets, enrollment_decisions, trigger_observations,
    scheduled_actions, revocations TO codename_api;
GRANT SELECT (org_id, id, source_id, source_ref, transition_no, observed_sha) ON trigger_observations TO codename_api;
GRANT SELECT, INSERT, UPDATE (head_sha, transition_no, lookup_fence_no, lookup_expires_at, lookup_pending, accepted_etag)
    ON trigger_observation_heads TO codename_api;
GRANT INSERT (org_id, source_id, delivery_id, event_type, raw_body, signature_header) ON webhook_deliveries TO codename_api;
GRANT UPDATE (processed_at, verified), DELETE ON webhook_deliveries TO codename_worker;
GRANT SELECT ON enrollment_decisions, trigger_observations, scheduled_actions, source_connections, backup_policies,
    revisions, revision_artifacts, revision_secrets, applications, release_placements, release_placement_states,
    revocations, work_receipts, resource_observations TO codename_signer;
GRANT SELECT ON verified_builder_evidence TO codename_api, codename_signer;
GRANT INSERT ON verified_builder_evidence TO codename_signer;
GRANT SELECT, INSERT, UPDATE ON agent_progress_checkpoints, agent_return_challenges, agent_receipt_watermarks TO codename_signer;
GRANT SELECT, INSERT ON agent_identity_quarantines TO codename_signer;
GRANT SELECT, UPDATE (released_at, released_by, release_operation_id, release_mfa_challenge_id)
    ON agent_identity_quarantines TO codename_api;
GRANT INSERT ON agents TO codename_signer;
GRANT UPDATE (public_key_fingerprint, approved_roles, enrollment_generation, trust_generation, approved_at) ON agents TO codename_signer;
GRANT UPDATE (agent_id, csr_fingerprint, csr_der, delivery_public_key, poll_challenge_mac, consumed_at) ON enrollments TO codename_signer;
GRANT SELECT (org_id, id, agent_id, target_id, requested_roles, generation, trust_generation, phase, revoked_at, expires_at)
    ON enrollments TO codename_worker, codename_signer;
GRANT SELECT (csr_fingerprint, csr_der, delivery_public_key, request_approved_by, request_approved_at, consumed_at)
    ON enrollments TO codename_signer;
GRANT SELECT (org_id,user_id,role,revoked_at) ON memberships TO codename_signer;
GRANT SELECT (id,credential_generation,disabled_at) ON users TO codename_signer;
GRANT SELECT (id,user_id,expires_at,revoked_at,credential_generation,trust_generation) ON human_sessions TO codename_signer;
GRANT SELECT ON agent_sealing_keys TO codename_worker, codename_signer;
GRANT INSERT, UPDATE (retired_at, revoked_at) ON agent_sealing_keys TO codename_signer;
GRANT SELECT (org_id, agent_id, enrollment_generation, key_id, revoked_at), UPDATE (revoked_at)
    ON agent_sealing_keys TO codename_recovery;
GRANT UPDATE (restore_locked, upgrade_failed_locked) ON installations TO codename_recovery;
GRANT SELECT, INSERT ON recovery_checkpoint_entries TO codename_signer, codename_recovery;
GRANT SELECT ON recovery_checkpoint_entries TO codename_worker;
GRANT SELECT, INSERT, UPDATE ON recovery_checkpoint_destinations TO codename_recovery;
GRANT SELECT (installation_id, endpoint, bucket, org_id, verified_at, credential_generation)
    ON recovery_checkpoint_destinations TO codename_worker;
GRANT SELECT (installation_id, verified_at) ON recovery_checkpoint_destinations TO codename_api;
GRANT SELECT (cause, stage, trust_generation, emergency) ON recovery_states TO codename_api;
GRANT SELECT (installation_id, cause, stage, trust_generation) ON recovery_states TO codename_worker, codename_signer;
GRANT SELECT, INSERT, UPDATE (cause, stage, trust_generation, floor_generation, checkpoint_sequence, checkpoint_generation,
    checkpoint_digest, emergency, updated_at) ON recovery_states TO codename_recovery;
GRANT SELECT ON release_placement_states TO codename_api;
GRANT SELECT, INSERT, UPDATE ON release_placement_states TO codename_worker;
GRANT SELECT, INSERT, UPDATE (phase) ON release_command_runs TO codename_worker;
GRANT SELECT ON operation_authorizations TO codename_worker, codename_signer;
GRANT SELECT, UPDATE (protected_until) ON artifact_submissions TO codename_worker;
GRANT SELECT ON agent_certificates TO codename_worker;

GRANT DELETE ON staged_secret_values, outbox, logs, log_gaps, dns_records TO codename_worker;
GRANT INSERT ON audit_events TO codename_signer;
GRANT USAGE ON SEQUENCE logs_id_seq TO codename_worker;
GRANT USAGE ON SEQUENCE audit_events_id_seq TO codename_api, codename_worker, codename_signer, codename_recovery;

GRANT SELECT (id, policy_generation, ai_write_disabled, operation_acceptance_sequence) ON organizations TO codename_signer;
GRANT SELECT (org_id, project_id, id, protected, mutable_keys, confirmation_risks, generation, policy_generation)
    ON environments TO codename_signer;
GRANT SELECT (org_id, id, project_id, environment_id, application_id, revision_id, generation) ON releases TO codename_signer;
GRANT SELECT (org_id, id, actor_kind, actor_id, project_id, environment_id, action, subject_id, subject_name, plan_digest, input_digest,
    typed_input, base_policy_generation, trust_generation, phase, expires_at)
    ON change_plans TO codename_signer;
GRANT SELECT (org_id, id, plan_id, plan_digest, actor_id, project_id, environment_id, subject_kind, subject_id, action,
    scope_kind, policy_generation, trust_generation, phase, cancel_requested_at, release_id, authority, authority_ref, trigger_ref, schedule_ref,
    confirmed_revision_ref)
    ON operations TO codename_signer;
GRANT SELECT ON agents, operation_steps, step_signing_intents, resource_fences, agent_certificates, signed_envelopes TO codename_signer;
-- 선언과 스코프를 다시 계산하고, 실행 결과는 노드 서명으로 확인한다.
GRANT SELECT (org_id, id, project_id, environment_id, application_id, service_id, host, port_name,
    exposure_mode, dns_mode, routing_mode, selected_group_id, tunnel_id, account_id,
    approved_origin_addresses, route_generation, pending_operation_id, pending_change,
    pending_exposure_mode, pending_tunnel_id, pending_account_id) ON routes TO codename_signer;
GRANT SELECT (org_id, project_id, environment_id, route_id, group_id) ON route_groups TO codename_signer;
GRANT SELECT (org_id, id, project_id, environment_id, application_id, service_id, group_id, desired_replicas,
    max_per_server, server_pin, generation, issued_restart_ordinal) ON placements TO codename_signer;
GRANT SELECT (org_id, id, project_id, environment_id, application_id, placement_id, group_id, slot,
    server_id, target_id, reservation_id) ON assignments TO codename_signer;
GRANT SELECT (org_id, id, runtime, server_id, cluster_id, generation, capabilities) ON targets TO codename_signer;
GRANT SELECT (org_id, id, roles, network_provider, generation, decommissioned_at) ON servers TO codename_signer;
GRANT SELECT (org_id, id, runtime, edge_server_id, generation) ON placement_groups TO codename_signer;
GRANT SELECT (org_id, group_id, target_id, runtime) ON placement_group_targets TO codename_signer;
GRANT SELECT (org_id, project_id, environment_id, group_id) ON placement_group_grants TO codename_signer;
GRANT SELECT (org_id, id, project_id, environment_id, application_id, name, availability, spec) ON services TO codename_signer;
GRANT SELECT (org_id, id, project_id, environment_id, name, server_id, size_bytes, access_mode, generation)
    ON volume_claims TO codename_signer;
GRANT SELECT (org_id, project_id, environment_id, application_id, service_id, claim_id, mount_path, read_only)
    ON service_volume_mounts TO codename_signer;
GRANT SELECT (org_id, id, project_id, environment_id, secret_key, generation, delivery_mode, needs_review, archived_at)
    ON secret_refs TO codename_signer;
GRANT SELECT (org_id, id, secret_id, version_no, purpose, revoked_at) ON secret_versions TO codename_signer;
GRANT SELECT (org_id, id, group_id, account_id, runtime, provider_type, connector_version_id, connector_purpose,
    generation, delete_operation_id) ON tunnels TO codename_signer;
GRANT SELECT (org_id, id, architecture, max_concurrent, generation) ON build_pools TO codename_signer;
GRANT SELECT (org_id, pool_id, server_id) ON build_pool_members TO codename_signer;
GRANT SELECT (org_id, id, origin, repository, pull_version_id, push_version_id, generation)
    ON registry_accounts TO codename_signer;
GRANT SELECT (org_id, id, project_id, environment_id, application_id, registry_id, digest, source_sha, platforms)
    ON artifact_submissions TO codename_signer;
GRANT SELECT (org_id, project_id, environment_id, cluster_id, namespace, gateway_namespace, gateway_name)
    ON cluster_bindings TO codename_signer;
GRANT SELECT (org_id, id, installation_id, endpoint, bucket, prefix, credential_version_id, credential_purpose, generation)
    ON backup_destinations TO codename_signer;
GRANT INSERT ON agent_certificates, signed_envelopes TO codename_signer;

GRANT INSERT ON host_reservations, revocations, audit_events TO codename_recovery;
GRANT SELECT (org_id, id, revoked_at) ON api_tokens, agents, confirmation_tokens, enrollments TO codename_recovery;
GRANT SELECT (org_id, agent_id, serial, revoked_at) ON agent_certificates TO codename_recovery;
GRANT SELECT (org_id, id, needs_review) ON secret_refs TO codename_recovery;
GRANT SELECT (org_id, id, active) ON provider_accounts TO codename_recovery;
GRANT SELECT (org_id, id, phase) ON tunnels TO codename_recovery;
GRANT UPDATE (revoked_at) ON api_tokens, agents, agent_certificates, confirmation_tokens, enrollments TO codename_recovery;
GRANT UPDATE (needs_review) ON secret_refs TO codename_recovery;
GRANT UPDATE (active) ON provider_accounts TO codename_recovery;
GRANT UPDATE (phase) ON tunnels TO codename_recovery;

-- +goose StatementBegin
DO $install$
DECLARE table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['recovery_checkpoint_entries','recovery_checkpoint_destinations','installation_audit']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format('CREATE POLICY installation_scope ON %I TO codename_api,codename_worker,codename_signer,codename_recovery
            USING (installation_id::text = current_setting(''app.installation_id'',true))
            WITH CHECK (installation_id::text = current_setting(''app.installation_id'',true))', table_name);
    END LOOP;
END
$install$;
-- +goose StatementEnd

ALTER TABLE recovery_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE recovery_states FORCE ROW LEVEL SECURITY;
CREATE POLICY recovery_state_read ON recovery_states FOR SELECT
    TO codename_api, codename_worker, codename_signer, codename_recovery
    USING (installation_id = codename.local_installation());
CREATE POLICY recovery_state_insert ON recovery_states FOR INSERT TO codename_recovery
    WITH CHECK (installation_id = codename.local_installation());
CREATE POLICY recovery_state_advance ON recovery_states FOR UPDATE TO codename_recovery
    USING (installation_id = codename.local_installation())
    WITH CHECK (installation_id = codename.local_installation());

ALTER TABLE recovery_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE recovery_targets FORCE ROW LEVEL SECURITY;
CREATE POLICY installation_scope ON recovery_targets TO codename_api, codename_worker, codename_signer, codename_recovery
    USING (installation_id = codename.local_installation())
    WITH CHECK (installation_id = codename.local_installation());
CREATE POLICY recovery_mark_during_replay ON recovery_targets AS RESTRICTIVE FOR INSERT TO codename_recovery
    WITH CHECK (excluded_at IS NULL AND EXISTS (
        SELECT FROM recovery_states s WHERE s.installation_id=recovery_targets.installation_id
          AND s.stage IN ('awaiting-checkpoint','checkpoint-unavailable')));
CREATE POLICY recovery_exclusion_once ON recovery_targets AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (excluded_at IS NULL AND EXISTS (
        SELECT FROM recovery_states s WHERE s.installation_id=recovery_targets.installation_id
          AND ((target_kind='node' AND s.stage='awaiting-nodes') OR (target_kind='provider' AND s.stage='awaiting-providers'))))
    WITH CHECK (excluded_at IS NOT NULL);
CREATE POLICY recovery_reset_before_replay ON recovery_targets AS RESTRICTIVE FOR DELETE TO codename_recovery
    USING (EXISTS (SELECT FROM recovery_states s WHERE s.installation_id = recovery_targets.installation_id AND s.stage = 'awaiting-checkpoint'));

GRANT SELECT ON recovery_targets TO codename_api, codename_worker, codename_signer, codename_recovery;
GRANT INSERT, DELETE, UPDATE (excluded_at, exclusion_reason) ON recovery_targets TO codename_recovery;
GRANT SELECT (trust_generation) ON agents TO codename_recovery;

-- Recovery must enumerate every organization's keys before binding ordinary tenant RLS.
GRANT SELECT (id, installation_id) ON organizations TO codename_recovery;
CREATE POLICY recovery_organizations ON organizations FOR SELECT TO codename_recovery
    USING (installation_id = codename.local_installation());
CREATE POLICY recovery_organizations_scope ON organizations AS RESTRICTIVE FOR SELECT TO codename_recovery
    USING (installation_id = codename.local_installation());
GRANT SELECT (trust_generation, expires_at, recent_mfa_at) ON human_sessions TO codename_recovery;

CREATE POLICY recovery_excluded_agent ON agents AS RESTRICTIVE TO codename_signer
    USING (NOT EXISTS (SELECT FROM recovery_targets t JOIN recovery_states r USING (installation_id)
        WHERE t.target_kind='node' AND t.org_id=agents.org_id AND t.target_id=agents.id
          AND t.excluded_at IS NOT NULL AND r.stage<>'unlocked'))
    WITH CHECK (NOT EXISTS (SELECT FROM recovery_targets t JOIN recovery_states r USING (installation_id)
        WHERE t.target_kind='node' AND t.org_id=agents.org_id AND t.target_id=agents.id
          AND t.excluded_at IS NOT NULL AND r.stage<>'unlocked'));
CREATE POLICY recovery_excluded_certificate ON agent_certificates AS RESTRICTIVE FOR INSERT TO codename_signer
    WITH CHECK (NOT EXISTS (SELECT FROM recovery_targets t JOIN recovery_states r USING (installation_id)
        WHERE t.target_kind='node' AND t.org_id=agent_certificates.org_id AND t.target_id=agent_certificates.agent_id
          AND t.excluded_at IS NOT NULL AND r.stage<>'unlocked'));
CREATE POLICY recovery_excluded_provider ON provider_accounts AS RESTRICTIVE FOR UPDATE TO codename_api
    WITH CHECK (NOT active OR NOT EXISTS (SELECT FROM recovery_targets t
        WHERE t.target_kind='provider' AND t.org_id=provider_accounts.org_id AND t.target_id=provider_accounts.id
          AND t.excluded_at IS NOT NULL AND EXISTS (SELECT FROM recovery_states r WHERE r.stage<>'unlocked')));

-- 0001 전에 만들어지는 goose 이력과 이미 존재하는 큐 객체도 전체 덤프에 들어간다.
GRANT SELECT ON ALL TABLES IN SCHEMA codename, codename_queue, codename_migrations TO codename_backup;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA codename, codename_queue, codename_migrations TO codename_backup;

-- 0010 · D-055 취소와 결정 재시도
ALTER TABLE decision_replays ADD COLUMN result_generation generation_no;

-- +goose StatementBegin
CREATE FUNCTION settle_unstarted_cancellation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, codename AS $fn$
BEGIN
    -- The operation row also serializes worker lease acquisition.
    IF OLD.phase = 'Queued' AND OLD.cancel_requested_at IS NULL AND NEW.cancel_requested_at IS NOT NULL
       AND NOT EXISTS (SELECT FROM operation_steps s WHERE s.org_id = OLD.org_id
                       AND s.operation_id = OLD.id AND s.attempt > 0) THEN
        NEW.phase := 'Cancelled';
        NEW.finished_at := NEW.cancel_requested_at;
        IF EXISTS (SELECT FROM api_tokens t JOIN organizations o ON o.id = t.org_id
                   WHERE t.org_id = OLD.org_id AND t.id = OLD.actor_id
                   AND t.kind = 'ai' AND o.ai_write_disabled AND OLD.authority = 'managed') THEN
            NEW.reason := 'ai-disabled';
        END IF;
    END IF;
    RETURN NEW;
END;
$fn$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION settle_unstarted_cancellation() FROM PUBLIC;

CREATE TRIGGER settle_unstarted_cancellation BEFORE UPDATE OF cancel_requested_at ON operations
    FOR EACH ROW EXECUTE FUNCTION settle_unstarted_cancellation();

-- 0011 · D-060 작업·로그 관측 커서
-- Log text stays in logs. Keep the position after log removal so old cursors
-- can distinguish a retention gap from a stream with no new data.
CREATE TABLE observation_stream_entries (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    position bigint GENERATED ALWAYS AS IDENTITY,
    project_id uuid,
    environment_id uuid,
    application_id uuid,
    service_id uuid,
    operation_id uuid,
    log_id bigint,
    phase operation_phase,
    observed_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, position),
    CHECK ((phase IS NOT NULL AND operation_id IS NOT NULL AND log_id IS NULL)
        OR (phase IS NULL AND log_id IS NOT NULL AND application_id IS NOT NULL))
);
CREATE INDEX observation_stream_application ON observation_stream_entries (org_id, application_id, position);
CREATE INDEX observation_stream_operation ON observation_stream_entries (org_id, operation_id, position);
CREATE INDEX observation_stream_expiry ON observation_stream_entries (org_id, recorded_at);


ALTER TABLE observation_stream_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE observation_stream_entries FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON observation_stream_entries TO codename_api, codename_worker
    USING (org_id = codename.tenant_org()) WITH CHECK (org_id = codename.tenant_org());

GRANT SELECT, INSERT ON observation_stream_entries TO codename_api, codename_worker;
GRANT DELETE ON observation_stream_entries TO codename_worker;
GRANT USAGE ON SEQUENCE observation_stream_entries_position_seq TO codename_api, codename_worker;

-- +goose StatementBegin
CREATE FUNCTION append_operation_stream_entry() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, codename AS $fn$
DECLARE app uuid;
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.phase = OLD.phase THEN
        RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('codename/observations/' || NEW.org_id::text, 0));
    IF NEW.subject_kind = 'Application' THEN
        app := NEW.subject_id;
    END IF;
    IF TG_OP = 'INSERT' THEN
        INSERT INTO observation_stream_entries
            (org_id, project_id, environment_id, application_id, operation_id, phase, observed_at)
        VALUES (NEW.org_id, NEW.project_id, NEW.environment_id, app, NEW.id, 'Queued', NEW.created_at);
        IF NEW.phase = 'Queued' THEN
            RETURN NEW;
        END IF;
    END IF;
    INSERT INTO observation_stream_entries
        (org_id, project_id, environment_id, application_id, operation_id, phase, observed_at)
    VALUES (NEW.org_id, NEW.project_id, NEW.environment_id, app, NEW.id, NEW.phase, coalesce(NEW.finished_at, clock_timestamp()));
    RETURN NEW;
END;
$fn$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION append_log_stream_entry() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, codename AS $fn$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('codename/observations/' || NEW.org_id::text, 0));
    INSERT INTO observation_stream_entries
        (org_id, project_id, environment_id, application_id, service_id, operation_id, log_id, observed_at)
    VALUES (NEW.org_id, NEW.project_id, NEW.environment_id, NEW.application_id, NEW.service_id, NEW.operation_id, NEW.id, NEW.observed_at);
    RETURN NEW;
END;
$fn$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION prune_observation_stream_entries() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, codename AS $fn$
BEGIN
    -- Cursors expire after a day. Leave a day of tombstones beyond log retention.
    DELETE FROM observation_stream_entries
    WHERE org_id = NEW.org_id AND position IN (
        SELECT position FROM observation_stream_entries
        WHERE org_id = NEW.org_id AND recorded_at < now() - interval '8 days'
        ORDER BY recorded_at LIMIT 32
    );
    RETURN NEW;
END;
$fn$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION append_operation_stream_entry(), append_log_stream_entry(),
    prune_observation_stream_entries() FROM PUBLIC;

CREATE TRIGGER observe_operation_phase AFTER INSERT OR UPDATE OF phase, cancel_requested_at ON operations
    FOR EACH ROW EXECUTE FUNCTION append_operation_stream_entry();
CREATE TRIGGER observe_inserted_log AFTER INSERT ON logs FOR EACH ROW EXECUTE FUNCTION append_log_stream_entry();
CREATE TRIGGER prune_observations AFTER INSERT ON observation_stream_entries
    FOR EACH ROW WHEN (current_user = 'codename_worker' AND NEW.position % 32 = 0) EXECUTE FUNCTION prune_observation_stream_entries();

-- 0012 · D-048 AI 중단과 취소
ALTER TABLE operations ADD COLUMN cancellation_reason text CHECK (cancellation_reason = 'ai-disabled');

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION settle_unstarted_cancellation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, codename AS $fn$
BEGIN
    IF OLD.cancel_requested_at IS NOT NULL OR NEW.cancel_requested_at IS NULL OR OLD.finished_at IS NOT NULL THEN
        RETURN NEW;
    END IF;
    IF EXISTS (SELECT FROM api_tokens t JOIN organizations o ON o.id = t.org_id
               WHERE t.org_id = OLD.org_id AND t.id = OLD.actor_id
               AND t.kind = 'ai' AND o.ai_write_disabled AND OLD.authority = 'managed') THEN
        NEW.cancellation_reason := 'ai-disabled';
    END IF;
    IF OLD.phase = 'Queued'
       AND NOT EXISTS (SELECT FROM operation_steps s WHERE s.org_id = OLD.org_id
                       AND s.operation_id = OLD.id AND s.attempt > 0)
       AND NOT EXISTS (SELECT FROM release_command_runs c WHERE c.org_id = OLD.org_id AND c.operation_id = OLD.id)
       AND NOT EXISTS (SELECT FROM release_target_states t WHERE t.org_id = OLD.org_id AND t.release_id = OLD.release_id) THEN
        NEW.phase := 'Cancelled';
        NEW.reason := NEW.cancellation_reason;
        NEW.finished_at := NEW.cancel_requested_at;
    ELSIF OLD.phase <> 'Held' THEN
        NEW.phase := 'Cancelling';
        NEW.reason := NULL;
    END IF;
    RETURN NEW;
END;
$fn$;
-- +goose StatementEnd

CREATE INDEX operations_cancelling ON operations (org_id, cancel_requested_at, id) WHERE phase = 'Cancelling';

-- 0013 · D-012 배치와 확장
GRANT SELECT (org_id, release_id, placement_id) ON release_placements TO codename_worker;

-- 0020 · D-012·D-052 인벤토리와 서버 결속
GRANT SELECT (org_id, target_id, id, cpu_millicores, memory_bytes)
    ON runtime_reservations TO codename_api;

GRANT DELETE ON placement_group_targets TO codename_api;

ALTER TABLE servers ADD COLUMN provider_account_id uuid,
    ADD COLUMN open_tailnet_accepted boolean NOT NULL DEFAULT false,
    ADD FOREIGN KEY (org_id, provider_account_id) REFERENCES provider_accounts (org_id, id),
    ADD CHECK (network_provider = 'tailscale' OR (provider_account_id IS NULL AND NOT open_tailnet_accepted));

ALTER TABLE servers ADD COLUMN created_at timestamptz;
ALTER TABLE servers ALTER COLUMN created_at SET DEFAULT now();
ALTER TABLE clusters ADD COLUMN created_at timestamptz;
ALTER TABLE clusters ALTER COLUMN created_at SET DEFAULT now();
ALTER TABLE targets ADD COLUMN created_at timestamptz;
ALTER TABLE targets ALTER COLUMN created_at SET DEFAULT now();
ALTER TABLE placement_groups ADD COLUMN created_at timestamptz;
ALTER TABLE placement_groups ALTER COLUMN created_at SET DEFAULT now();
ALTER TABLE assignments ADD COLUMN created_at timestamptz;
ALTER TABLE assignments ALTER COLUMN created_at SET DEFAULT now();

ALTER TABLE servers ADD COLUMN updated_at timestamptz;
ALTER TABLE clusters ADD COLUMN updated_at timestamptz;
ALTER TABLE targets ADD COLUMN updated_at timestamptz;
ALTER TABLE placement_groups ADD COLUMN updated_at timestamptz;

-- 0030 · D-020·D-021 백업 자원 메타데이터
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

-- 0031 · D-021 백업 위치 검증 펜스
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

-- 0032 · D-021 백업 위치의 불변 근거
ALTER TABLE backups
    ADD COLUMN archive_destination_id uuid,
    ADD COLUMN archive_location_digest sha256_digest,
    ADD CONSTRAINT backup_archive_location_pair
        CHECK (num_nonnulls(archive_destination_id, archive_location_digest) IN (0, 2)),
    ADD FOREIGN KEY (org_id, installation_id, archive_destination_id)
        REFERENCES backup_destinations (org_id, installation_id, id);

-- 0040 · D-019·D-027 공급·서비스 설정
ALTER TABLE build_pools ADD COLUMN created_at timestamptz NOT NULL DEFAULT 'epoch',
                       ADD COLUMN updated_at timestamptz NOT NULL DEFAULT 'epoch';
ALTER TABLE build_pools ALTER COLUMN created_at SET DEFAULT now(), ALTER COLUMN updated_at SET DEFAULT now();
ALTER TABLE services ADD COLUMN secret_bindings jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(secret_bindings) = 'object');
GRANT DELETE ON build_pool_members TO codename_api;

-- 0051 · D-047·D-052 공급자 승인 범위
ALTER TABLE provider_accounts
    ADD COLUMN requested_zone_refs text[] CHECK (cardinality(requested_zone_refs) <= 64),
    ADD COLUMN requested_tags text[] CHECK (requested_tags <@ ARRAY['tag:codename-server', 'tag:codename-cp', 'tag:codename-ci']::text[]);

-- 0056 · D-019 GC와 참조 경합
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
GRANT INSERT (org_id, registry_id, digest), UPDATE (claimed_at, deleted_at) ON registry_collection_claims TO codename_worker;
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
        AND c.deleted_at IS NULL) THEN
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

-- 0064 · D-012 K 노드 인벤토리
CREATE TABLE kubernetes_node_inventory (
    org_id uuid NOT NULL,
    target_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    enrollment_generation generation_no NOT NULL,
    trust_generation generation_no NOT NULL,
    certificate_serial bytea NOT NULL,
    generation generation_no NOT NULL,
    observed_at timestamptz NOT NULL,
    nodes jsonb NOT NULL CHECK (jsonb_typeof(nodes) = 'array' AND jsonb_array_length(nodes) <= 500),
    signed_report bytea NOT NULL CHECK (octet_length(signed_report) BETWEEN 1 AND 262143),
    PRIMARY KEY (org_id, target_id),
    FOREIGN KEY (org_id, agent_id, target_id) REFERENCES agents (org_id, id, target_id),
    FOREIGN KEY (org_id, agent_id, certificate_serial) REFERENCES agent_certificates (org_id, agent_id, serial)
);
ALTER TABLE kubernetes_node_inventory ENABLE ROW LEVEL SECURITY;
ALTER TABLE kubernetes_node_inventory FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON kubernetes_node_inventory TO codename_api, codename_worker, codename_signer, codename_recovery
    USING (org_id = codename.tenant_org()) WITH CHECK (org_id = codename.tenant_org());
GRANT SELECT ON kubernetes_node_inventory TO codename_api, codename_signer, codename_backup;
GRANT SELECT, INSERT, UPDATE ON kubernetes_node_inventory TO codename_worker;

-- 0071 · D-061 요청별 감사 색인
SET search_path = codename, pg_catalog;

CREATE INDEX audit_events_request ON audit_events (org_id, request_id);

-- 0081 · D-057 복원 중 노드 MFA 확인
CREATE POLICY recovery_node_mfa_evidence ON mfa_consumptions FOR SELECT TO codename_signer
    USING (EXISTS (
        SELECT FROM enrollment_decisions d
        JOIN enrollments e ON (e.org_id,e.id)=(d.org_id,d.enrollment_id)
        JOIN recovery_targets t ON (t.org_id,t.target_id)=(e.org_id,e.agent_id) AND t.target_kind='node'
        JOIN recovery_states r USING (installation_id)
        WHERE d.org_id=codename.tenant_org() AND d.mfa_challenge_id=mfa_consumptions.challenge_id
          AND d.enrollment_id::text=current_setting('app.recovery_enrollment_id',true)
          AND t.installation_id=codename.local_installation() AND t.excluded_at IS NULL
          AND r.stage='awaiting-nodes' AND r.trust_generation=e.trust_generation
    ));

-- 0082 · D-071 가입 키 재시도
ALTER TABLE operation_steps ADD COLUMN tailnet_issue_started_at timestamptz;
GRANT UPDATE (tailnet_issue_started_at) ON operation_steps TO codename_worker;

-- 0089 · D-055 실행기 대기
ALTER TABLE operations ADD COLUMN executor_wait_count integer NOT NULL DEFAULT 0 CHECK (executor_wait_count BETWEEN 0 AND 8);
GRANT UPDATE (executor_wait_count) ON operations TO codename_worker;
GRANT UPDATE (pending_operation_id, pending_change, pending_exposure_mode, pending_tunnel_id, pending_account_id, updated_at)
    ON routes TO codename_worker;

-- 0091 · D-021 키 회전·침해 이력
CREATE TABLE storage_key_history (
    installation_id uuid NOT NULL REFERENCES installations(id) ON DELETE CASCADE,
    purpose text NOT NULL CHECK (purpose IN (
        'runtime', 'build', 'registry-pull', 'registry-push', 'source-key', 'webhook',
        'notification', 'backup', 'provider-cloudflare', 'provider-tailscale', 'connector', 'tailnet-join'
    )),
    key_id text NOT NULL CHECK (key_id ~ '^[0-9a-f]{64}$'),
    retired boolean NOT NULL,
    compromised boolean NOT NULL CHECK (NOT compromised OR retired),
    PRIMARY KEY (installation_id, purpose, key_id, retired, compromised)
);

ALTER TABLE storage_key_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE storage_key_history FORCE ROW LEVEL SECURITY;
CREATE POLICY installation_scope ON storage_key_history TO codename_worker
    USING (installation_id::text = current_setting('app.installation_id', true))
    WITH CHECK (installation_id::text = current_setting('app.installation_id', true));

GRANT SELECT, INSERT ON storage_key_history TO codename_worker;
GRANT SELECT ON storage_key_history TO codename_backup;

-- 0093 · D-012 재시작 승인 원장
CREATE TABLE approved_restart_steps (
    org_id uuid NOT NULL,
    plan_id uuid NOT NULL,
    plan_digest sha256_digest NOT NULL,
    step_no integer NOT NULL CHECK (step_no BETWEEN 0 AND 499),
    placement_id uuid NOT NULL,
    target_id uuid NOT NULL,
    revision_id uuid NOT NULL,
    previous_ordinal seq_no NOT NULL,
    issued_ordinal generation_no NOT NULL CHECK (issued_ordinal > previous_ordinal),
    interrupts boolean NOT NULL,
    PRIMARY KEY (org_id, plan_id, step_no),
    FOREIGN KEY (org_id, plan_id, plan_digest) REFERENCES change_plans (org_id, id, plan_digest) ON DELETE CASCADE
);
ALTER TABLE approved_restart_steps ENABLE ROW LEVEL SECURITY;
ALTER TABLE approved_restart_steps FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON approved_restart_steps TO codename_api, codename_signer
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT INSERT ON approved_restart_steps TO codename_api;
GRANT SELECT ON approved_restart_steps TO codename_signer, codename_backup;

-- 0094 · D-012 롤아웃 서명 관측
CREATE TABLE rollout_workload_evidence (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    step_no integer NOT NULL,
    target_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    session_id uuid NOT NULL,
    report_sequence generation_no NOT NULL,
    observed_at timestamptz NOT NULL,
    work_digest sha256_digest NOT NULL,
    report_digest sha256_digest NOT NULL,
    restart_ordinal seq_no NOT NULL,
    PRIMARY KEY (org_id, operation_id, step_no, target_id),
    FOREIGN KEY (org_id, operation_id, step_no, work_digest, target_id, agent_id)
        REFERENCES operation_steps (org_id, operation_id, step_no, work_digest, target_id, agent_id)
        ON DELETE CASCADE
);

ALTER TABLE rollout_workload_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE rollout_workload_evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON rollout_workload_evidence TO codename_worker
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT SELECT, INSERT ON rollout_workload_evidence TO codename_worker;
GRANT UPDATE (session_id, report_sequence, observed_at, report_digest) ON rollout_workload_evidence TO codename_worker;
GRANT SELECT ON rollout_workload_evidence TO codename_backup;

-- 0096 · D-028 등록 토큰 관리
-- 0054_agent_registration already adds enrollments.issued_at and the signer's read of it.
GRANT UPDATE (revoked_at) ON enrollments TO codename_api;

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

-- 0097 · D-052·D-059 가입 자격 접수
-- 0066_tailnet_claim already creates tailnet_join_admissions. The claim
-- authority additionally binds the material to the server's provider account.
GRANT SELECT (account_id) ON tailnet_join_material TO codename_api;

-- 0099 · D-047·D-059 라우트 보류 해소
REVOKE UPDATE (pending_operation_id, pending_change, pending_exposure_mode, pending_tunnel_id, pending_account_id, updated_at)
    ON routes FROM codename_worker;

-- 0100 · D-012 서명된 지속 준비
-- A row kept only the digest of the latest report. A rollout in flight collects its window again from signed reports.
DELETE FROM rollout_workload_evidence;
ALTER TABLE rollout_workload_evidence
    DROP CONSTRAINT rollout_workload_evidence_pkey,
    ADD COLUMN report_signing_bytes bytea NOT NULL CHECK (octet_length(report_signing_bytes) BETWEEN 1 AND 8192),
    ADD COLUMN report_signature bytea NOT NULL CHECK (octet_length(report_signature) = 64),
    ADD CONSTRAINT rollout_workload_evidence_report_digest CHECK (report_digest = sha256(report_signing_bytes)),
    ADD PRIMARY KEY (org_id, operation_id, step_no, target_id, session_id, report_sequence);
CREATE INDEX rollout_workload_evidence_window
    ON rollout_workload_evidence (org_id, operation_id, step_no, target_id, observed_at DESC);
REVOKE UPDATE (session_id, report_sequence, observed_at, report_digest) ON rollout_workload_evidence FROM codename_worker;
ALTER POLICY tenant_scope ON rollout_workload_evidence TO codename_worker, codename_signer;
GRANT SELECT ON rollout_workload_evidence TO codename_signer;
-- The signer matches a placement to its approved rollout limits in the application spec by name.
GRANT SELECT (name) ON placements TO codename_signer;

-- 0101 · A02 라우트 전환 승인 원장
CREATE TABLE approved_docker_route_shifts (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    placement_id uuid NOT NULL,
    route_id uuid NOT NULL,
    route_generation generation_no NOT NULL,
    PRIMARY KEY (org_id, operation_id, placement_id),
    UNIQUE (org_id, route_id, route_generation),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id) ON DELETE CASCADE
);
ALTER TABLE approved_docker_route_shifts ENABLE ROW LEVEL SECURITY;
ALTER TABLE approved_docker_route_shifts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON approved_docker_route_shifts TO codename_api, codename_signer, codename_worker
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT INSERT ON approved_docker_route_shifts TO codename_api;
GRANT SELECT ON approved_docker_route_shifts TO codename_signer, codename_worker, codename_backup;

GRANT SELECT (private_address) ON servers TO codename_signer;

-- 0102 · A07 대상·리스 결속
ALTER TABLE agent_progress_checkpoints
    ADD COLUMN docker_workload_capable boolean NOT NULL DEFAULT false,
    ADD COLUMN docker_workload_lease_until timestamptz;

CREATE TABLE approved_docker_placement_members (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    placement_id uuid NOT NULL,
    group_generation generation_no NOT NULL,
    target_id uuid NOT NULL,
    target_generation generation_no NOT NULL,
    agent_id uuid NOT NULL,
    enrollment_generation generation_no NOT NULL,
    PRIMARY KEY (org_id, operation_id, placement_id, target_id, agent_id),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id) ON DELETE CASCADE
);
ALTER TABLE approved_docker_placement_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE approved_docker_placement_members FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON approved_docker_placement_members TO codename_api, codename_signer, codename_worker
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT INSERT ON approved_docker_placement_members TO codename_api;
GRANT SELECT ON approved_docker_placement_members TO codename_signer, codename_worker, codename_backup;

-- 0103 · A07 Docker 재시작 선행 판단
GRANT SELECT (org_id, agent_id, enrollment_generation, trust_generation, docker_workload_capable, docker_workload_lease_until)
    ON codename.agent_progress_checkpoints TO codename_api;

-- 0126 · A07 등록 재시작 능력
ALTER TABLE agent_progress_checkpoints ADD COLUMN restart_capable boolean NOT NULL DEFAULT false;
GRANT SELECT (restart_capable) ON codename.agent_progress_checkpoints TO codename_api;

-- 0127 · A25·D-019 RunBuild 독립 근거
ALTER TABLE change_plans ADD COLUMN runbuild_source jsonb
    CHECK (runbuild_source IS NULL OR (action = 'planAppDeploy' AND jsonb_typeof(runbuild_source) = 'object'));
GRANT SELECT (runbuild_source, base_generation) ON codename.change_plans TO codename_signer;

CREATE TABLE codename.builder_terminal_receipts (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    step_no integer NOT NULL,
    sequence_no codename.generation_no NOT NULL,
    phase text NOT NULL CHECK (phase IN ('Completed', 'Rejected')),
    verified_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (org_id, operation_id, step_no, sequence_no),
    FOREIGN KEY (org_id, operation_id, step_no, sequence_no, phase)
        REFERENCES codename.work_receipts (org_id, operation_id, step_no, sequence_no, phase)
);
ALTER TABLE codename.builder_terminal_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE codename.builder_terminal_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON codename.builder_terminal_receipts
  USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
GRANT SELECT ON codename.builder_terminal_receipts TO codename_worker, codename_signer;
GRANT INSERT (org_id, operation_id, step_no, sequence_no, phase)
    ON codename.builder_terminal_receipts TO codename_signer;

-- 0132 · A21 대상별 단일 커넥터
CREATE UNIQUE INDEX agents_one_live_connector_per_target ON agents (org_id, target_id)
    WHERE approved_at IS NOT NULL AND revoked_at IS NULL AND 'cluster-connector'::agent_role = ANY(approved_roles);

-- 0133 · A09 Gateway·listener 승인 결속
ALTER TABLE cluster_bindings ADD COLUMN gateway_listener dns_label;
GRANT SELECT (gateway_listener) ON cluster_bindings TO codename_signer;


ALTER TABLE agent_progress_checkpoints
    ADD COLUMN cluster_binding_capability text,
    ADD COLUMN cluster_verification_sequence bigint NOT NULL DEFAULT 0 CHECK (cluster_verification_sequence >= 0),
    ADD COLUMN cluster_verified_at timestamptz;
GRANT SELECT (cluster_binding_capability, cluster_verified_at) ON agent_progress_checkpoints TO codename_api;

-- 0137 · A20·D-028 만료 복귀
-- The signer records a proven expired-certificate return as one Pending enrollment of the
-- existing agent. A person approves it with approveEnrollment; the column grant leaves the
-- approval, poll, generation and revocation columns to their defaults.
GRANT INSERT (org_id, id, target_id, agent_id, requested_roles, token_mac, consumed_at, csr_fingerprint,
    csr_der, delivery_public_key, trust_generation, expires_at, phase) ON enrollments TO codename_signer;
CREATE POLICY signer_return_request ON enrollments AS RESTRICTIVE FOR INSERT TO codename_signer
    WITH CHECK (enrollments.agent_id IS NOT NULL AND enrollments.phase = 'Pending'
        AND enrollments.consumed_at IS NOT NULL AND enrollments.delivery_public_key IS NOT NULL
        AND enrollments.csr_fingerprint = sha256(enrollments.csr_der)
        AND enrollments.token_mac = sha256(convert_to('codename/return-request/v1:' || enrollments.id::text, 'UTF8'))
        AND enrollments.expires_at > statement_timestamp()
        AND enrollments.expires_at <= statement_timestamp() + interval '24 hours'
        AND EXISTS (
            SELECT FROM agents AS a
            WHERE (a.org_id, a.id, a.target_id, a.trust_generation)
                    = (enrollments.org_id, enrollments.agent_id, enrollments.target_id, enrollments.trust_generation)
                AND a.approved_roles = enrollments.requested_roles
                AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL));
CREATE UNIQUE INDEX enrollments_open_return ON enrollments (org_id, agent_id)
    WHERE agent_id IS NOT NULL AND phase = 'Pending' AND revoked_at IS NULL;

-- The signer closes only an expired open request before recording the next one. The policy
-- leaves its locked reads of revoked enrollments visible; the trigger keeps revocation final.
GRANT UPDATE (revoked_at) ON enrollments TO codename_signer;
CREATE POLICY signer_return_request_close ON enrollments AS RESTRICTIVE FOR UPDATE TO codename_signer
    USING (true)
    WITH CHECK (revoked_at IS NULL OR (agent_id IS NOT NULL AND phase = 'Pending' AND expires_at <= statement_timestamp()));
-- +goose StatementBegin
CREATE FUNCTION enforce_enrollment_revocation() RETURNS trigger LANGUAGE plpgsql
SET search_path = codename, pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'enrollment revocation is final' USING ERRCODE = '23514';
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION enforce_enrollment_revocation() FROM PUBLIC;
CREATE TRIGGER enforce_enrollment_revocation
    BEFORE UPDATE OF revoked_at ON enrollments
    FOR EACH ROW WHEN (OLD.revoked_at IS NOT NULL) EXECUTE FUNCTION enforce_enrollment_revocation();

-- A return approval names the request it approves and the quarantine incident it released.
ALTER TABLE agent_replacement_approvals
    ADD COLUMN enrollment_id uuid,
    ADD COLUMN quarantine_incident_id uuid,
    ADD FOREIGN KEY (org_id, enrollment_id) REFERENCES enrollments (org_id, id),
    ADD FOREIGN KEY (org_id, quarantine_incident_id) REFERENCES agent_identity_quarantines (org_id, incident_id),
    ADD UNIQUE (org_id, enrollment_id),
    ADD CHECK ((purpose = 'return') = (enrollment_id IS NOT NULL)),
    ADD CHECK (quarantine_incident_id IS NULL OR purpose = 'return');
GRANT INSERT (enrollment_id, quarantine_incident_id) ON agent_replacement_approvals TO codename_api;

-- 0141 · CH-17 다중 라우트
ALTER TABLE approved_docker_route_shifts
    DROP CONSTRAINT approved_docker_route_shifts_pkey,
    ADD COLUMN route_ordinal integer NOT NULL DEFAULT 0 CHECK (route_ordinal >= 0),
    ADD COLUMN logical_step_no integer,
    ADD COLUMN extra_step_no integer,
    ADD COLUMN profile text NOT NULL DEFAULT 'edge',
    ADD COLUMN tunnel_id uuid,
    ADD PRIMARY KEY (org_id, operation_id, placement_id, route_ordinal),
    ADD UNIQUE (org_id, operation_id, extra_step_no),
    ADD CHECK (profile IN ('edge', 'tunnel') AND (profile = 'tunnel') = (tunnel_id IS NOT NULL)),
    ADD CHECK (
        (route_ordinal = 0 AND profile = 'edge' AND extra_step_no IS NULL)
        OR (logical_step_no IS NOT NULL AND extra_step_no IS NOT NULL
            AND extra_step_no >= 5 AND extra_step_no > logical_step_no)
    ),
    ADD CHECK (logical_step_no >= 2 AND logical_step_no % 4 = 2);

-- 0142 · B2-05 공급자 결과 불명 수동 인계
-- D-057 correction (QA20-005): the local operator closes a result-unknown
-- recovery-provider-reissue by manual handover with an audited reason before
-- excluding the account. The recovery login may only move such an operation of
-- the generation in awaiting-providers from Held(result-unknown) to Failed.
GRANT SELECT (id, reason, failure_class) ON operations TO codename_recovery;
GRANT UPDATE (phase, reason, retry_at, failure_class, finished_at) ON operations TO codename_recovery;
CREATE POLICY recovery_provider_handover ON operations AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (action = 'recovery-provider-reissue' AND phase = 'Held' AND reason = 'result-unknown'
        AND EXISTS (SELECT FROM recovery_states r
            WHERE r.stage = 'awaiting-providers' AND r.trust_generation = operations.trust_generation))
    WITH CHECK (phase = 'Failed' AND reason IS NULL AND retry_at IS NULL
        AND failure_class = 'external_manual_handover' AND finished_at IS NOT NULL);

-- The phase trigger records that transition, and only it, in the observation stream.
ALTER POLICY tenant_scope ON observation_stream_entries TO codename_api, codename_worker, codename_recovery;
CREATE POLICY recovery_provider_handover ON observation_stream_entries AS RESTRICTIVE FOR INSERT TO codename_recovery
    WITH CHECK (phase = 'Failed' AND log_id IS NULL AND project_id IS NULL AND environment_id IS NULL
        AND application_id IS NULL AND service_id IS NULL AND EXISTS (SELECT FROM operations o
            WHERE o.org_id = observation_stream_entries.org_id AND o.id = observation_stream_entries.operation_id
                AND o.phase = 'Failed' AND o.failure_class = 'external_manual_handover'));
GRANT INSERT ON observation_stream_entries TO codename_recovery;
GRANT USAGE ON SEQUENCE observation_stream_entries_position_seq TO codename_recovery;

-- 0145 · A23·D-057 복구 인계 관측 결속
GRANT SELECT (finished_at) ON operations TO codename_recovery;
REVOKE INSERT ON observation_stream_entries FROM codename_recovery;
GRANT INSERT (org_id, project_id, environment_id, application_id, operation_id, phase, observed_at)
    ON observation_stream_entries TO codename_recovery;

-- The existing invoker trigger emits this row directly inside the operations
-- phase transition. The recovery login cannot append observations on its own.
ALTER POLICY recovery_provider_handover ON observation_stream_entries
    WITH CHECK (pg_trigger_depth() = 1 AND phase = 'Failed' AND log_id IS NULL AND project_id IS NULL
        AND environment_id IS NULL AND application_id IS NULL AND service_id IS NULL
        AND EXISTS (SELECT FROM operations o
            WHERE o.org_id = observation_stream_entries.org_id AND o.id = observation_stream_entries.operation_id
                AND o.phase = 'Failed' AND o.failure_class = 'external_manual_handover'
                AND o.finished_at = observation_stream_entries.observed_at));

-- 0146 · S-2 폐기·해체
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

-- 0147 · K-3 서명 관측 순번
ALTER TABLE agent_progress_checkpoints
    ADD COLUMN observation_heartbeat_sequence bigint NOT NULL DEFAULT 0 CHECK (observation_heartbeat_sequence >= 0);

CREATE TABLE agent_observation_watermarks (
    org_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    session_id uuid NOT NULL,
    observation_sequence bigint NOT NULL CHECK (observation_sequence > 0),
    heartbeat_sequence bigint NOT NULL CHECK (heartbeat_sequence > observation_sequence),
    validated_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, agent_id, resource_id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id)
);

ALTER TABLE agent_observation_watermarks ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_observation_watermarks FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_observation_watermarks_org ON agent_observation_watermarks TO codename_signer
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT SELECT, INSERT, UPDATE, DELETE ON agent_observation_watermarks TO codename_signer;

-- 0148 · B6-02 라우트 퇴역 대상
GRANT SELECT (target_id, resource_id, resource_generation, role, authorized_action)
    ON step_signing_intents TO codename_api;
CREATE INDEX signing_edge_route_history ON step_signing_intents (org_id, resource_id, resource_generation)
    WHERE role = 'edge' AND authorized_action = 'ApplyRoute';

-- 0150 · D-019 ImagePull 승인 원장
CREATE TABLE approved_registry_pulls (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    registry_id uuid NOT NULL,
    registry_generation generation_no NOT NULL,
    version_id uuid NOT NULL,
    PRIMARY KEY (org_id, operation_id),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id),
    FOREIGN KEY (org_id, registry_id) REFERENCES registry_accounts (org_id, id),
    FOREIGN KEY (org_id, version_id) REFERENCES secret_versions (org_id, id)
);

ALTER TABLE approved_registry_pulls ENABLE ROW LEVEL SECURITY;
ALTER TABLE approved_registry_pulls FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON approved_registry_pulls TO codename_api, codename_worker, codename_signer
    USING (org_id = codename.tenant_org()) WITH CHECK (org_id = codename.tenant_org());
GRANT SELECT ON approved_registry_pulls TO codename_api, codename_worker, codename_signer, codename_backup;
GRANT INSERT ON approved_registry_pulls TO codename_api;

-- 0151 · D-057 위임과 영속 폐기 원본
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

-- 0152 · S-3 독립 확인과 채택 원장
ALTER TABLE agent_progress_checkpoints
    ADD COLUMN observation_lease_until timestamptz,
    ADD COLUMN edge_route_binding_capable boolean NOT NULL DEFAULT false,
    ADD COLUMN docker_serving_capable boolean NOT NULL DEFAULT false;
ALTER TABLE resource_observations
    ALTER COLUMN report_counter TYPE seq_no,
    ADD COLUMN report_session_id uuid;

GRANT SELECT (reason) ON operations TO codename_signer;
GRANT SELECT (diff_digest) ON change_plans TO codename_signer;
GRANT SELECT ON plan_index TO codename_signer;
GRANT SELECT (active_group_id) ON assignments TO codename_signer;

CREATE TABLE transition_adoption_verifications (
    org_id uuid NOT NULL,
    plan_id uuid NOT NULL,
    plan_digest sha256_digest NOT NULL,
    evidence_digest sha256_digest NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, plan_id),
    UNIQUE (org_id, plan_id, plan_digest, evidence_digest),
    FOREIGN KEY (org_id, plan_id, plan_digest) REFERENCES change_plans (org_id, id, plan_digest) ON DELETE CASCADE
);

ALTER TABLE transition_adoption_verifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE transition_adoption_verifications FORCE ROW LEVEL SECURITY;
CREATE POLICY transition_verifications_org ON transition_adoption_verifications TO codename_api, codename_signer
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT SELECT ON transition_adoption_verifications TO codename_api;
GRANT SELECT, INSERT, UPDATE (expires_at) ON transition_adoption_verifications TO codename_signer;

CREATE TABLE transition_adoptions (
    org_id uuid NOT NULL,
    previous_operation_id uuid NOT NULL,
    target_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    adoption_operation_id uuid NOT NULL,
    plan_id uuid NOT NULL,
    plan_digest sha256_digest NOT NULL,
    previous_fence generation_no NOT NULL,
    evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object'),
    evidence_digest sha256_digest NOT NULL,
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 512),
    mfa_challenge_id uuid NOT NULL,
    approver_session_id uuid NOT NULL,
    adopted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (org_id, previous_operation_id, target_id, resource_id),
    UNIQUE (org_id, adoption_operation_id),
    UNIQUE (org_id, target_id, resource_id, previous_fence),
    FOREIGN KEY (org_id, previous_operation_id) REFERENCES operations (org_id, id),
    FOREIGN KEY (org_id, adoption_operation_id) REFERENCES operations (org_id, id),
    FOREIGN KEY (org_id, target_id) REFERENCES targets (org_id, id),
    FOREIGN KEY (org_id, plan_id, plan_digest, evidence_digest)
        REFERENCES transition_adoption_verifications (org_id, plan_id, plan_digest, evidence_digest),
    FOREIGN KEY (mfa_challenge_id) REFERENCES mfa_consumptions (challenge_id),
    FOREIGN KEY (mfa_challenge_id, approver_session_id) REFERENCES step_up_challenges (id, session_id),
    CHECK (adoption_operation_id <> previous_operation_id)
);

ALTER TABLE transition_adoptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE transition_adoptions FORCE ROW LEVEL SECURITY;
CREATE POLICY transition_adoptions_org ON transition_adoptions TO codename_api, codename_signer, codename_worker
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT SELECT, INSERT ON transition_adoptions TO codename_api;
GRANT SELECT ON transition_adoptions TO codename_worker, codename_signer;

CREATE TABLE transition_adoption_uses (
    org_id uuid NOT NULL,
    adoption_operation_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    step_no integer NOT NULL,
    sequence_no generation_no NOT NULL,
    signed_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, adoption_operation_id),
    UNIQUE (org_id, operation_id, step_no, sequence_no),
    FOREIGN KEY (org_id, adoption_operation_id)
        REFERENCES transition_adoptions (org_id, adoption_operation_id),
    FOREIGN KEY (org_id, operation_id, step_no, sequence_no)
        REFERENCES signed_envelopes (org_id, operation_id, step_no, sequence_no),
    CHECK (adoption_operation_id <> operation_id)
);

ALTER TABLE transition_adoption_uses ENABLE ROW LEVEL SECURITY;
ALTER TABLE transition_adoption_uses FORCE ROW LEVEL SECURITY;
CREATE POLICY transition_adoption_uses_org ON transition_adoption_uses TO codename_signer
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT SELECT, INSERT ON transition_adoption_uses TO codename_signer;

CREATE POLICY transition_adoption_mfa_evidence ON mfa_consumptions FOR SELECT TO codename_signer
    USING (EXISTS (
        SELECT FROM transition_adoptions adopted
        WHERE (adopted.mfa_challenge_id,adopted.approver_session_id)=(mfa_consumptions.challenge_id,mfa_consumptions.session_id)
          AND adopted.org_id=codename.tenant_org()
    ));

-- 0153 · D-054 인증서 갱신의 영수증 재전송 결속
ALTER TABLE agent_progress_checkpoints
    ADD COLUMN renewal_replay_session uuid,
    ADD COLUMN renewal_replay_for uuid,
    ADD COLUMN renewal_replay_until timestamptz,
    ADD COLUMN renewal_replay_through bigint,
    ADD COLUMN renewal_replay_after bigint,
    ADD COLUMN session_live_until timestamptz,
    ADD COLUMN session_heartbeat_at timestamptz,
    ADD COLUMN session_lease_acknowledged boolean NOT NULL DEFAULT false,
    ADD COLUMN session_remote_address inet,
    ADD CONSTRAINT agent_session_presence CHECK (
        num_nonnulls(session_live_until, session_remote_address) IN (0, 2)
        AND (session_heartbeat_at IS NULL OR
             (session_live_until IS NOT NULL AND session_heartbeat_at < session_live_until))
        AND (NOT session_lease_acknowledged OR session_heartbeat_at IS NOT NULL)
    ),
    ADD CONSTRAINT agent_renewal_replay_binding CHECK (
        num_nonnulls(renewal_replay_session, renewal_replay_for, renewal_replay_until, renewal_replay_through, renewal_replay_after) IN (0, 5)
        AND renewal_replay_after >= 0 AND renewal_replay_through > renewal_replay_after
    );

-- 0154 · S-2b 사용자 삭제 검토 범위
ALTER POLICY owner_user_delete_review ON users USING (
    current_setting('app.user_delete_review', true) = 'on'
    AND installation_id = codename.local_installation()
    AND EXISTS (
        SELECT FROM installation_owners own
        JOIN memberships target ON target.org_id = own.org_id
        JOIN memberships actor ON actor.org_id = own.org_id
        WHERE own.installation_id = users.installation_id AND own.org_id = codename.tenant_org()
            AND target.user_id = users.id
            AND actor.user_id = codename.tenant_subject() AND actor.role = 'admin' AND actor.revoked_at IS NULL
    )
);

-- 0155 · D-056 앱 작업 중 미룬 GitHub 트리거
CREATE TABLE deferred_github_triggers (
    org_id uuid NOT NULL,
    application_id uuid NOT NULL,
    source_id uuid NOT NULL,
    source_ref text NOT NULL CHECK (length(source_ref) BETWEEN 1 AND 255),
    transition_no generation_no NOT NULL,
    observation_id uuid NOT NULL,
    blocking_operation_id uuid NOT NULL,
    deferred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, application_id),
    FOREIGN KEY (org_id, application_id) REFERENCES applications (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, source_id, source_ref, transition_no)
        REFERENCES trigger_observations (org_id, source_id, source_ref, transition_no) ON DELETE CASCADE,
    FOREIGN KEY (org_id, observation_id) REFERENCES trigger_observations (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, blocking_operation_id) REFERENCES operations (org_id, id)
);
CREATE INDEX deferred_github_triggers_source ON deferred_github_triggers (org_id, source_id, source_ref);
ALTER TABLE deferred_github_triggers ENABLE ROW LEVEL SECURITY;
ALTER TABLE deferred_github_triggers FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON deferred_github_triggers TO codename_api
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT SELECT, INSERT, UPDATE, DELETE ON deferred_github_triggers TO codename_api;
GRANT SELECT ON deferred_github_triggers TO codename_backup;

-- 0156 · D-055 미수락 입증의 저널 일치 기록
ALTER TABLE agent_progress_checkpoints
    ADD COLUMN journal_proven_counter seq_no,
    ADD COLUMN journal_proven_at timestamptz,
    ADD CONSTRAINT agent_journal_proof CHECK (
        num_nonnulls(journal_proven_counter, journal_proven_at) IN (0, 2)
        AND journal_proven_counter <= counter
    );
GRANT SELECT (journal_proven_counter, journal_proven_at) ON agent_progress_checkpoints TO codename_api;
GRANT SELECT (attempt, expires_at, trust_generation, enrollment_generation) ON step_signing_intents TO codename_api;
GRANT SELECT (org_id, operation_id, step_no, sequence_no, phase) ON work_receipts TO codename_api;

-- 0157 · D-029 K Gateway 라우트 이력(B6-02 확장)
-- 운영 이관은 새 색인을 트랜잭션 밖에서 CONCURRENTLY로 만들고, 유효해진 뒤 이전 색인을 지운다(12 §4.4).
CREATE INDEX signing_route_history ON step_signing_intents (org_id, resource_id, resource_generation)
    WHERE authorized_action = 'ApplyRoute' AND role IN ('edge', 'cluster-connector');
DROP INDEX signing_edge_route_history;

-- +goose Down
-- 빈 DB 왕복과 폐기 가능한 시험 인스턴스에서만 사용한다. 운영 복귀는 보존 가능한 expand/contract를 따른다.
DROP SCHEMA codename CASCADE;
