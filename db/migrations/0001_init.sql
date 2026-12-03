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
CREATE INDEX releases_history ON releases (org_id, application_id, created_at DESC, id);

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
    CHECK (NOT active OR scope_verified_at IS NOT NULL)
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
    FOREIGN KEY (org_id, connector_version_id, connector_purpose) REFERENCES secret_versions (org_id, id, purpose)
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
    CHECK (dns_mode <> 'managed' OR account_id IS NOT NULL)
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
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, id, plan_digest),
    UNIQUE (org_id, id, plan_digest, scope_key),
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id),
    CHECK (environment_id IS NULL OR project_id IS NOT NULL)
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
    FOREIGN KEY (org_id, credential_version_id, credential_purpose) REFERENCES secret_versions (org_id, id, purpose)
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
    head_sha text NOT NULL CHECK (head_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    transition_no generation_no NOT NULL,
    lookup_started_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, source_id, source_ref),
    FOREIGN KEY (org_id, source_id, source_ref, transition_no)
        REFERENCES trigger_observations (org_id, source_id, source_ref, transition_no)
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
    event_kind text NOT NULL CHECK (event_kind IN ('token-revoked','session-revoked','certificate-revoked','provider-revoked','account-disabled','account-deleted','role-removed','trust-advanced')),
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
                'source_hook_index', 'dispatch_organizations', 'recovery_checkpoint_destinations'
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
        EXECUTE format('CREATE POLICY scoped_lookup ON %I TO codename_api, codename_worker, codename_signer, codename_recovery
            USING (%s = current_setting(%L, true)) WITH CHECK (%s = current_setting(%L, true))',
            t.name, t.expression,t.setting,t.expression,t.setting);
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
GRANT SELECT, INSERT, UPDATE ON users, mfa_challenges, recovery_codes, human_sessions, step_up_challenges TO codename_api;
GRANT SELECT (id, credential_generation, disabled_at) ON users TO codename_worker;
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
GRANT UPDATE (phase) ON change_plans TO codename_api;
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
GRANT UPDATE (attempt, lease_holder, lease_fence, lease_expires_at, completed_at) ON operation_steps TO codename_worker;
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
GRANT SELECT, INSERT, UPDATE (head_sha, transition_no, lookup_started_at) ON trigger_observation_heads TO codename_api;
GRANT INSERT (org_id, source_id, delivery_id, event_type, raw_body, signature_header) ON webhook_deliveries TO codename_api;
GRANT UPDATE (processed_at, verified), DELETE ON webhook_deliveries TO codename_worker;
GRANT SELECT ON enrollment_decisions, trigger_observations, scheduled_actions, source_connections, backup_policies,
    revisions, revision_artifacts, revision_secrets, applications, release_placements, release_placement_states,
    revocations, work_receipts, resource_observations TO codename_signer;
GRANT SELECT ON verified_builder_evidence TO codename_api, codename_signer;
GRANT INSERT ON verified_builder_evidence TO codename_signer;
GRANT SELECT, INSERT, UPDATE ON agent_progress_checkpoints, agent_return_challenges, agent_receipt_watermarks TO codename_signer;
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
GRANT SELECT ON recovery_checkpoint_destinations TO codename_worker;
GRANT SELECT (installation_id, verified_at) ON recovery_checkpoint_destinations TO codename_api;
GRANT SELECT (cause, stage, emergency) ON recovery_states TO codename_api;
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
CREATE POLICY recovery_state_read ON recovery_states FOR SELECT TO codename_api, codename_recovery
    USING (installation_id = codename.local_installation());
CREATE POLICY recovery_state_insert ON recovery_states FOR INSERT TO codename_recovery
    WITH CHECK (installation_id = codename.local_installation());
CREATE POLICY recovery_state_advance ON recovery_states FOR UPDATE TO codename_recovery
    USING (installation_id = codename.local_installation())
    WITH CHECK (installation_id = codename.local_installation());

-- 0001 전에 만들어지는 goose 이력과 이미 존재하는 큐 객체도 전체 덤프에 들어간다.
GRANT SELECT ON ALL TABLES IN SCHEMA codename, codename_queue, codename_migrations TO codename_backup;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA codename, codename_queue, codename_migrations TO codename_backup;

-- +goose Down
-- 빈 DB 왕복과 폐기 가능한 시험 인스턴스에서만 사용한다. 운영 복귀는 보존 가능한 expand/contract를 따른다.
DROP SCHEMA codename CASCADE;
