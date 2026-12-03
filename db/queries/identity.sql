-- name: BindIdentityInstallation :exec
SELECT set_config('app.installation_id', sqlc.arg(installation_id)::uuid::text, true);

-- name: CheckpointEvidenceConfigured :one
SELECT EXISTS (
    SELECT FROM recovery_checkpoint_destinations
    WHERE installation_id = sqlc.arg(installation_id) AND verified_at IS NOT NULL
);

-- name: BindIdentitySubject :exec
SELECT set_config('app.subject_id', sqlc.arg(subject_id)::uuid::text, true);

-- name: BindIdentityOrganization :exec
SELECT set_config('app.org_id', sqlc.arg(org_id)::uuid::text, true);

-- name: BindIdentityAccount :exec
SELECT set_config('app.account_name', sqlc.arg(account_name)::text, true);

-- name: BindIdentityChallenge :exec
SELECT set_config('app.challenge_id', sqlc.arg(challenge_id)::uuid::text, true);

-- name: BindIdentitySession :exec
SELECT set_config('app.session_id', sqlc.arg(session_id)::uuid::text, true);

-- name: BindCredentialMAC :exec
SELECT set_config('app.lookup_mac', sqlc.arg(mac)::bytea::text, true);

-- name: LockBootstrap :exec
SELECT pg_advisory_xact_lock(hashtextextended('bootstrap/' || sqlc.arg(installation_id)::uuid::text, 0));

-- name: IdentityInstallation :one
SELECT access_profile, isolation_profile, management_origin, bootstrapped_at,
    restore_locked, upgrade_failed_locked,
    (issuance_lock_reason IS NOT DISTINCT FROM 'cp-history-regressed')::boolean AS history_regressed
FROM installations WHERE id = $1;

-- name: LockTrustGeneration :one
SELECT trust_generation::bigint FROM installations WHERE id = $1 FOR SHARE;

-- name: MarkBootstrapped :execrows
UPDATE installations SET bootstrapped_at = now() WHERE id = $1 AND bootstrapped_at IS NULL;

-- name: FindIdentityUser :one
SELECT id, account_name, password_phc, mfa_ciphertext, credential_generation::bigint, coalesce(last_totp_step, 0)::bigint AS last_totp_step, disabled_at FROM users WHERE installation_id = $1 AND account_name = $2;

-- name: LockIdentityUser :one
SELECT id, account_name, password_phc, mfa_ciphertext, credential_generation::bigint, coalesce(last_totp_step, 0)::bigint AS last_totp_step, disabled_at FROM users WHERE installation_id = $1 AND id = $2 FOR UPDATE;

-- name: InsertIdentityUser :exec
INSERT INTO users (id, installation_id, account_name, password_phc, mfa_ciphertext, credential_generation, last_totp_step)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: UpdateIdentityUser :execrows
UPDATE users SET account_name = $3, password_phc = $4, mfa_ciphertext = $5,
    credential_generation = $6, last_totp_step = $7,
    disabled_at = CASE WHEN sqlc.arg(disabled)::boolean THEN coalesce(disabled_at, now()) ELSE NULL END
WHERE installation_id = $1 AND id = $2;

-- name: InsertOwnerOrganization :exec
INSERT INTO organizations (id, installation_id, name) VALUES ($1, $2, 'default');

-- name: InsertOwnerOrganizationLink :exec
INSERT INTO installation_owners (installation_id, org_id) VALUES ($1, $2);

-- name: InsertOwnerMembership :exec
INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, 'admin');

-- name: LockOrganizationMembership :one
SELECT role FROM memberships WHERE org_id = $1 AND user_id = $2 AND revoked_at IS NULL FOR SHARE;

-- name: RevokeBootstrapTokens :exec
UPDATE bootstrap_tokens SET revoked_at = now() WHERE installation_id = $1 AND revoked_at IS NULL;

-- name: InsertBootstrapToken :exec
INSERT INTO bootstrap_tokens (installation_id, token_mac, expires_at) VALUES ($1, $2, $3);

-- name: ConsumeBootstrapToken :execrows
UPDATE bootstrap_tokens SET consumed_at = sqlc.arg(at)
WHERE installation_id = $1 AND token_mac = $2 AND consumed_at IS NULL AND revoked_at IS NULL
AND expires_at > sqlc.arg(at);

-- name: InsertIdentityChallenge :exec
INSERT INTO mfa_challenges
(id, installation_id, user_id, purpose, challenge_mac, pending_ciphertext, expires_at, credential_generation, trust_generation, bootstrap_token_mac)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);

-- name: LockSetupChallenge :one
SELECT id, user_id, challenge_mac::bytea, pending_ciphertext, expires_at, coalesce(credential_generation, 0)::bigint AS credential_generation, coalesce(trust_generation, 0)::bigint AS trust_generation FROM mfa_challenges c
WHERE c.installation_id = $1 AND c.id = $2 AND c.purpose = 'setup' AND c.consumed_at IS NULL
  AND EXISTS (SELECT FROM bootstrap_tokens b WHERE b.installation_id = c.installation_id
              AND b.token_mac = c.bootstrap_token_mac AND b.revoked_at IS NULL AND b.consumed_at IS NOT NULL)
FOR UPDATE;

-- name: FindLoginChallenge :one
SELECT id, user_id, challenge_mac::bytea, pending_ciphertext, expires_at, coalesce(credential_generation, 0)::bigint AS credential_generation, coalesce(trust_generation, 0)::bigint AS trust_generation FROM mfa_challenges
WHERE installation_id = $1 AND challenge_mac = $2 AND purpose = 'login' AND consumed_at IS NULL;

-- name: LockLoginChallenge :one
SELECT id, user_id, challenge_mac::bytea, pending_ciphertext, expires_at, coalesce(credential_generation, 0)::bigint AS credential_generation, coalesce(trust_generation, 0)::bigint AS trust_generation FROM mfa_challenges
WHERE installation_id = $1 AND id = $2 AND purpose = 'login' AND consumed_at IS NULL FOR UPDATE;

-- name: ConsumeIdentityChallenge :execrows
UPDATE mfa_challenges SET consumed_at = now(),
    pending_ciphertext = CASE WHEN purpose = 'setup' THEN ''::bytea ELSE NULL END
WHERE installation_id = $1 AND id = $2 AND consumed_at IS NULL;

-- name: InsertRecoveryCode :exec
INSERT INTO recovery_codes (user_id, code_mac) VALUES ($1, $2);

-- name: ConsumeRecoveryCode :execrows
UPDATE recovery_codes SET consumed_at = $3
WHERE user_id = $1 AND code_mac = $2 AND consumed_at IS NULL;

-- name: FindHumanSession :one
SELECT id, user_id, session_mac::bytea, credential_generation::bigint, trust_generation::bigint, authenticated_at, recent_mfa_at, last_seen_at, expires_at, revoked_at FROM human_sessions s WHERE s.session_mac = $1;

-- name: LockHumanSession :one
SELECT id, user_id, session_mac::bytea, credential_generation::bigint, trust_generation::bigint, authenticated_at, recent_mfa_at, last_seen_at, expires_at, revoked_at FROM human_sessions WHERE id = $1 FOR UPDATE;

-- name: InsertHumanSession :exec
INSERT INTO human_sessions
(id, user_id, session_mac, credential_generation, trust_generation, authenticated_at, recent_mfa_at, last_seen_at, expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9);

-- name: UpdateHumanSession :execrows
UPDATE human_sessions SET last_seen_at = $2,
  revoked_at = CASE WHEN sqlc.arg(revoked)::boolean THEN coalesce(revoked_at, now()) ELSE revoked_at END
WHERE id = $1;

-- name: InsertStepUpChallenge :exec
INSERT INTO step_up_challenges (id,session_id,operation_id,request_digest,challenge_expires_at)
VALUES ($1,$2,'bound-intent',$3,$4);

-- name: FindStepUpChallenge :one
SELECT id, session_id, request_digest::bytea, challenge_expires_at, proof_mac::bytea, proof_expires_at FROM step_up_challenges WHERE id = $1 FOR UPDATE;

-- name: FindStepUpProof :one
SELECT id, session_id, request_digest::bytea, challenge_expires_at, proof_mac::bytea, proof_expires_at FROM step_up_challenges WHERE proof_mac = $1;

-- name: UpdateStepUpProof :execrows
UPDATE step_up_challenges SET proof_mac = $2, proof_expires_at = $3, verified_at = now()
WHERE id = $1 AND verified_at IS NULL;

-- name: ConsumeStepUpProof :execrows
INSERT INTO mfa_consumptions (challenge_id,session_id,consumed_at,action,action_intent_digest) VALUES ($1,$2,$3,$4,$5)
ON CONFLICT DO NOTHING;

-- name: WriteInstallationAudit :exec
INSERT INTO installation_audit (installation_id,request_id,action,decision,safe_fields)
VALUES ($1,$2,$3,$4,$5);

-- name: WriteTenantAudit :exec
INSERT INTO audit_events (org_id,public_id,subject_actor,operation_id,request_id,action,result,safe_fields)
VALUES ($1,gen_random_uuid(),$2,$3,$4,$5,$6,$7);

-- name: OwnerOrganization :one
SELECT org_id FROM installation_owners WHERE installation_id = $1;

-- name: AuthorizedOrganization :one
SELECT o.policy_generation::bigint
FROM organizations o JOIN memberships m ON m.org_id = o.id
WHERE o.installation_id = $1 AND o.id = $2 AND m.user_id = $3 AND m.revoked_at IS NULL AND m.role = 'admin';

-- name: OwnerAdministrators :many
SELECT user_id FROM memberships WHERE org_id = $1 AND role = 'admin' AND revoked_at IS NULL;

-- name: AdminHasMFA :one
SELECT EXISTS (SELECT FROM users WHERE installation_id = $1 AND id = $2 AND disabled_at IS NULL
               AND octet_length(mfa_ciphertext) > 0);

-- name: RecoveryLoginWindow :one
SELECT (i.restore_locked OR i.issuance_lock_reason IS NOT DISTINCT FROM 'cp-history-regressed'
    OR EXISTS (SELECT FROM recovery_states WHERE stage<>'unlocked'))::boolean AS recovery_locked,
    (NOT i.upgrade_failed_locked AND i.trust_generation=sqlc.arg(generation)::bigint
        AND EXISTS (SELECT FROM recovery_states WHERE trust_generation=i.trust_generation
            AND stage IN ('checkpoint-unavailable','awaiting-administrator','awaiting-nodes','awaiting-providers','awaiting-unlock')))::boolean AS administrator_window
FROM installations i WHERE i.id = sqlc.arg(installation_id);

-- name: RecoveryLoginAdministrator :one
SELECT EXISTS (SELECT FROM memberships m JOIN users u ON u.id=m.user_id
    WHERE m.org_id=sqlc.arg(org_id)::uuid AND m.user_id=sqlc.arg(user_id)::uuid AND m.revoked_at IS NULL
      AND u.installation_id=sqlc.arg(installation_id)::uuid AND u.disabled_at IS NULL);
