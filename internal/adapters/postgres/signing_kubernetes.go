package postgres

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// KubernetesStepEvidence is what the API approved for one connector step.
// It names the connector, namespace, service and revision; which stage may be
// signed is decided from node receipts, not from these rows.
type KubernetesStepEvidence struct {
	ManagedStepEvidence
	Namespace          string
	Retire             bool
	RequiredNodeLabels []runtime.KubernetesNodeLabel
}

// IntentRole reports which agent role the leased step addresses.
func (tx *SigningStepTx) IntentRole(ctx context.Context) (string, error) {
	var role string
	err := tx.tx.QueryRow(ctx, `
SELECT intent.role::text
FROM operation_steps AS step
JOIN step_signing_intents AS intent ON (intent.org_id, intent.operation_id, intent.step_no, intent.attempt)
  = (step.org_id, step.operation_id, step.step_no, step.attempt)
WHERE (step.org_id, step.operation_id, step.step_no) = ($1,$2,$3)`, postgresID(tx.key.OrganizationID),
		postgresID(ports.ID(tx.key.OperationID)), signedStepNumber(uint32(tx.key.Step))).Scan(&role)
	return role, rowError("could not read the signing intent role", err)
}

const kubernetesStepEvidence = `
SELECT o.project_id, o.environment_id, p.id, u.id, h.id, placement.group_id, application.id, placement.id,
       service.id, revision.id, p.plan_digest::bytea, artifact.digest::bytea, intent.resource_id,
       image.repository, backend.number, o.policy_generation::bigint,
       application.generation::bigint, h.expires_at,
       step.lease_holder, step.lease_fence::bigint, step.attempt, step.lease_expires_at, step.work_digest::bytea,
       intent.target_id, intent.agent_id, intent.canonical_input, intent.resource_fence::bigint,
       intent.enrollment_generation::bigint, intent.nonce, intent.issued_at, intent.expires_at, signed.signature, signed.key_id, o.phase::text, o.action,
       binding.namespace::text, intent.authorized_action = 'RetireRevision',
       coalesce(restart.issued_ordinal,0)::bigint, coalesce(restart.previous_ordinal,0)::bigint,
       coalesce(rollout.min_ready,-1), coalesce(rollout.drain,-1), revision_placement.require,
       NOT EXISTS (
           SELECT FROM signed_envelopes AS previous
           JOIN step_signing_intents AS prior USING (org_id, operation_id, step_no, sequence_no)
           WHERE (prior.org_id, prior.operation_id, prior.step_no) = (step.org_id, step.operation_id, step.step_no)
             AND prior.attempt < step.attempt
       ) AS unsigned_predecessors
FROM operations AS o
JOIN operation_steps AS step ON (step.org_id, step.operation_id, step.step_no) = (o.org_id, o.id, $3)
JOIN operation_authorizations AS a ON (a.org_id, a.operation_id) = (o.org_id, o.id)
JOIN change_plans AS p ON (p.org_id, p.id, p.plan_digest) = (o.org_id, o.plan_id, o.plan_digest)` + approvedRolloutReleaseJoin + `
JOIN memberships AS m ON (m.org_id, m.user_id) = (o.org_id, a.principal_user_id)
JOIN organizations AS org ON org.id = o.org_id
JOIN installations AS i ON i.id = $4
JOIN environments AS env ON (env.org_id, env.id) = (o.org_id, o.environment_id)
JOIN human_sessions AS h ON (h.id, h.user_id) = (a.principal_session_id, a.principal_user_id)
JOIN users AS u ON u.id = h.user_id
JOIN applications AS application ON (application.org_id, application.project_id, application.environment_id, application.id)
  = (o.org_id, o.project_id, o.environment_id, o.subject_id)
JOIN step_signing_intents AS intent ON (intent.org_id, intent.operation_id, intent.step_no, intent.attempt)
  = (step.org_id, step.operation_id, step.step_no, step.attempt)
JOIN services AS service ON (service.org_id, service.application_id, service.id)
  = (application.org_id, application.id, intent.resource_id)
JOIN placements AS placement ON (placement.org_id, placement.application_id, placement.service_id)
  = (service.org_id, service.application_id, service.id)
JOIN placement_group_grants AS grant_row ON (grant_row.org_id, grant_row.project_id, grant_row.environment_id, grant_row.group_id)
  = (o.org_id, o.project_id, o.environment_id, placement.group_id)
JOIN placement_group_targets AS member ON (member.org_id, member.group_id, member.target_id)
  = (placement.org_id, placement.group_id, step.target_id)
JOIN targets AS target ON (target.org_id, target.id) = (member.org_id, member.target_id)
JOIN clusters cluster ON (cluster.org_id,cluster.id)=(target.org_id,target.cluster_id) AND cluster.decommissioned_at IS NULL
JOIN agents AS agent ON (agent.org_id, agent.id, agent.target_id, agent.enrollment_generation)
  = (intent.org_id, intent.agent_id, target.id, intent.enrollment_generation)` + connectorRestartJoin + connectorApprovedRevisionJoin + `
JOIN revision_artifacts AS ra ON (ra.org_id, ra.revision_id) = (revision.org_id, revision.id)
JOIN artifact_submissions AS artifact ON (artifact.org_id, artifact.id) = (ra.org_id, ra.artifact_id)
JOIN registry_accounts AS registry ON (registry.org_id, registry.id) = (artifact.org_id, artifact.registry_id)
JOIN cluster_bindings AS binding ON (binding.org_id, binding.project_id, binding.environment_id, binding.cluster_id)
  = (o.org_id, o.project_id, o.environment_id, target.cluster_id)
JOIN resource_fences AS fence ON (fence.org_id, fence.target_id, fence.resource_id)
  = (o.org_id, member.target_id, intent.resource_id)
LEFT JOIN signed_envelopes AS signed ON (signed.org_id, signed.operation_id, signed.step_no, signed.sequence_no) = (intent.org_id, intent.operation_id, intent.step_no, intent.sequence_no)` + revisionImageJoin + rolloutLimitsJoin + connectorPlacementLabelsJoin + `
WHERE o.org_id = $1 AND o.id = $2 AND o.trust_generation = $5 AND i.trust_generation = o.trust_generation
  AND NOT (i.issuance_locked OR i.restore_locked OR i.upgrade_failed_locked)
  AND o.phase IN ('Queued', 'Prepare', 'Verify', 'Shift', 'Drain')
  AND o.cancel_requested_at IS NULL AND step.lease_expires_at > statement_timestamp() AND step.completed_at IS NULL
  AND o.authority = 'managed' AND o.scope_kind = 'environment'
  AND p.phase = 'Applied' AND p.action = o.action AND p.subject_id = o.subject_id AND p.actor_kind = 'human'
  AND p.actor_id = a.principal_user_id AND o.actor_id = a.principal_user_id
  AND p.trust_generation = o.trust_generation AND p.base_policy_generation = o.policy_generation
  AND a.policy_generation = o.policy_generation AND o.policy_generation = greatest(org.policy_generation, env.policy_generation)
  AND m.role = 'admin' AND m.revoked_at IS NULL AND u.disabled_at IS NULL AND h.revoked_at IS NULL
  AND h.credential_generation = u.credential_generation AND h.trust_generation = o.trust_generation
  AND h.expires_at > statement_timestamp()
  AND placement.desired_replicas = 1 AND placement.server_pin IS NULL
  AND member.runtime = 'kubernetes' AND target.runtime = 'kubernetes' AND service.availability = 'replicated'
  AND application.archived_at IS NULL AND registry.pull_version_id IS NULL
` + matchesRevisionImage + approvedRolloutGeneration + connectorReleaseApproval + `
  AND intent.resource_generation = application.generation
  AND intent.resource_fence = fence.fence_token AND fence.resource_generation = application.generation
  AND fence.work_digest = step.work_digest AND intent.lease_fence = step.lease_fence
  AND intent.trust_generation = o.trust_generation AND intent.policy_generation = o.policy_generation
  AND intent.role = 'cluster-connector' AND intent.authorized_action IN ('EnsureRevision', 'RetireRevision')
  AND intent.sequence_no = intent.attempt
  AND NOT EXISTS (SELECT FROM service_volume_mounts v WHERE v.org_id = service.org_id AND v.service_id = service.id)
  AND NOT EXISTS (SELECT FROM revision_secrets s WHERE s.org_id = revision.org_id AND s.revision_id = revision.id)
LIMIT 2`

func (tx *SigningStepTx) KubernetesEvidence(ctx context.Context) (KubernetesStepEvidence, error) {
	e, err := tx.kubernetesEvidence(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return KubernetesStepEvidence{}, ErrNotFound
	}
	return e, databaseError("could not read connector signing evidence", err)
}

func (tx *SigningStepTx) kubernetesEvidence(ctx context.Context) (KubernetesStepEvidence, error) {
	var e KubernetesStepEvidence
	var project, env, plan, principal, credential, group, app, resource, placement, service, revision, holder, target, agent pgtype.UUID
	var planDigest, imageDigest, nonce, digest, require []byte
	var policy, generation, lease, fence, enrollment, issued, previous int64
	var attempt, minReady, drain int32
	var signedKey pgtype.Text
	var expires time.Time
	if err := tx.bindApprover(ctx); err != nil {
		return e, err
	}
	// The signer reads this chain under the agent's receipt lock each time the
	// gateway polls for connector work. The default join search plans it in
	// seconds; the written order, which starts from the one operation, plans in
	// milliseconds. Rolling back the savepoint ends the setting.
	ordered, err := tx.tx.Begin(ctx)
	if err != nil {
		return e, err
	}
	defer func() { _ = ordered.Rollback(ctx) }()
	if _, err := ordered.Exec(ctx, "SET LOCAL join_collapse_limit = 1"); err != nil {
		return e, err
	}
	rows, err := ordered.Query(ctx, kubernetesStepEvidence, postgresID(tx.key.OrganizationID), postgresID(ports.ID(tx.key.OperationID)),
		signedStepNumber(uint32(tx.key.Step)), postgresID(tx.installation), signedStepGeneration(uint64(tx.key.TrustGeneration)))
	if err != nil {
		return e, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return e, err
		}
		return e, pgx.ErrNoRows
	}
	err = rows.Scan(&project, &env, &plan, &principal, &credential, &group, &app, &placement, &service, &revision,
		&planDigest, &imageDigest, &resource, &e.Repository, &e.Port, &policy, &generation, &e.CredentialExpires,
		&holder, &lease, &attempt, &expires, &digest, &target, &agent, &e.Input, &fence, &enrollment, &nonce,
		&e.Issued, &e.Expires, &e.Signature, &signedKey, &e.Phase, &e.Action, &e.Namespace, &e.Retire,
		&issued, &previous, &minReady, &drain, &require, &e.UnsignedPredecessors)
	if err != nil {
		return e, err
	}
	if rows.Next() || len(planDigest) != 32 || len(imageDigest) != 32 || len(digest) != 32 || len(nonce) != 32 {
		return e, pgx.ErrNoRows
	}
	e.Project, e.Environment, e.Plan, e.Principal, e.Credential = project.Bytes, env.Bytes, plan.Bytes, principal.Bytes, credential.Bytes
	e.Group, e.Resource, e.Placement, e.Service, e.Revision = group.Bytes, resource.Bytes, placement.Bytes, service.Bytes, revision.Bytes
	e.Application, e.Target, e.Agent = app.Bytes, target.Bytes, agent.Bytes
	e.PlanDigest, e.ImageDigest, e.Nonce = work.Digest(planDigest), work.Digest(imageDigest), [32]byte(nonce)
	e.Policy, e.Generation, e.Fence, e.Enrollment = unsignedCounter(policy), unsignedCounter(generation), unsignedCounter(fence), unsignedCounter(enrollment)
	e.RestartOrdinal, e.PreviousOrdinal = unsignedCounter(issued), unsignedCounter(previous)
	if e.Limits, err = rolloutLimits(minReady, drain, releases.MaxConnectorDrainTimeout); err != nil {
		return e, err
	}
	if e.RequiredNodeLabels, err = connectorNodeLabels(require); err != nil {
		return e, err
	}
	e.Lease = ports.LeaseFence{Key: tx.key, Token: work.ResourceFence(unsignedCounter(lease)), Attempt: unsignedStepNumber(attempt), ExpiresAt: expires, WorkDigest: work.Digest(digest)}
	e.Lease.Key.HolderID = holder.Bytes
	e.SigningKeyID = signedKey.String
	return e, rows.Err()
}

// PlacedRevision reads what a revision of the step's service declares for the
// step's placement. The signer asks only for the revision a verified node
// report names.
func (tx *SigningStepTx) PlacedRevision(ctx context.Context, step KubernetesStepEvidence, revision ports.ID) (PlacedRevision, error) {
	placed, err := loadPlacedRevision(ctx, tx.tx, tx.key.OrganizationID, step.Placement, step.Service, revision)
	return placed, rowError("could not read the restored connector revision", err)
}

func (tx *SigningStepTx) bindApprover(ctx context.Context) error {
	_, err := tx.tx.Exec(ctx, `
SELECT set_config('app.subject_id', principal_user_id::text, true)
FROM operation_authorizations WHERE org_id = $1 AND operation_id = $2 AND authority = 'managed'`,
		postgresID(tx.key.OrganizationID), postgresID(ports.ID(tx.key.OperationID)))
	return err
}

// ConnectorIntent is one revision work the signer signed for a connector
// resource. Phase is empty until a terminal node report is stored for it.
type ConnectorIntent struct {
	Operation, Agent         ports.ID
	Step                     uint32
	Fence, Trust, Enrollment uint64
	Input                    []byte
	Phase                    string
	SigningBytes, Signature  []byte
}

// ConnectorIntents pages backwards through the revision works signed for the
// resource of this step. A zero operation reads every operation.
func (tx *SigningStepTx) ConnectorIntents(ctx context.Context, step KubernetesStepEvidence, operation ports.ID, before uint64, limit int32) ([]ConnectorIntent, error) {
	rows, err := tx.tx.Query(ctx, `
SELECT prior.operation_id, prior.agent_id, prior.step_no, prior.resource_fence::bigint, prior.trust_generation::bigint,
       prior.enrollment_generation::bigint, prior.canonical_input, coalesce(receipt.phase, ''),
       receipt.report_signing_bytes, receipt.report_signature
FROM step_signing_intents AS prior
JOIN signed_envelopes AS signed USING (org_id, operation_id, step_no, sequence_no)
LEFT JOIN work_receipts AS receipt ON (receipt.org_id, receipt.operation_id, receipt.step_no, receipt.sequence_no)
  = (prior.org_id, prior.operation_id, prior.step_no, prior.sequence_no) AND receipt.phase IN ('Completed', 'Rejected')
WHERE prior.org_id = $1 AND prior.target_id = $2 AND prior.resource_id = $3
  AND prior.authorized_action = 'EnsureRevision' AND prior.role = 'cluster-connector'
  AND prior.resource_fence < $4 AND ($5::uuid IS NULL OR prior.operation_id = $5)
ORDER BY prior.resource_fence DESC, receipt.phase
LIMIT $6`, postgresID(tx.key.OrganizationID), postgresID(step.Target), postgresID(step.Resource),
		signedStepGeneration(before), pgtype.UUID{Bytes: operation, Valid: operation != (ports.ID{})}, limit)
	if err != nil {
		return nil, databaseError("could not read connector work history", err)
	}
	defer rows.Close()
	var result []ConnectorIntent
	for rows.Next() {
		var row ConnectorIntent
		var operation, agent pgtype.UUID
		var stepNo int32
		var fence, trust, enrollment int64
		if err := rows.Scan(&operation, &agent, &stepNo, &fence, &trust, &enrollment, &row.Input, &row.Phase,
			&row.SigningBytes, &row.Signature); err != nil {
			return nil, databaseError("could not read connector work", err)
		}
		row.Operation, row.Agent, row.Step = operation.Bytes, agent.Bytes, unsignedStepNumber(stepNo)
		row.Fence, row.Trust, row.Enrollment = unsignedCounter(fence), unsignedCounter(trust), unsignedCounter(enrollment)
		result = append(result, row)
	}
	return result, databaseError("could not finish connector work history", rows.Err())
}

// SignedObservation is a stored node report kept with the bytes its node signed.
type SignedObservation struct {
	SigningBytes, Signature []byte
}

// ConnectorObservations reads up to limit stored reports of the step's Service
// by the step's connector. The worker writes the rows and the projection that
// locates them, so the caller orders and trusts only the signed bytes.
func (tx *SigningStepTx) ConnectorObservations(ctx context.Context, step KubernetesStepEvidence, limit int32) ([]SignedObservation, error) {
	rows, err := tx.tx.Query(ctx, `
SELECT report_signing_bytes, report_signature FROM resource_observations
WHERE (org_id, target_id, agent_id) = ($1,$2,$3) AND observation->>'resource_id' = $4
LIMIT $5`, postgresID(tx.key.OrganizationID), postgresID(step.Target), postgresID(step.Agent), step.Service.String(), limit)
	if err != nil {
		return nil, databaseError("could not read connector observations", err)
	}
	defer rows.Close()
	var stored []SignedObservation
	for rows.Next() {
		var row SignedObservation
		if err := rows.Scan(&row.SigningBytes, &row.Signature); err != nil {
			return nil, databaseError("could not read a connector observation", err)
		}
		stored = append(stored, row)
	}
	return stored, databaseError("could not finish connector observations", rows.Err())
}

// ActiveSession reads the session the signer last admitted for an agent in
// one trust and enrollment generation, and the journal counter of the last
// node report the signer acknowledged in that generation.
func (tx *SigningStepTx) ActiveSession(ctx context.Context, agent ports.ID, trust, enrollment uint64) (ports.ID, uint64, error) {
	var session pgtype.UUID
	var counter int64
	err := tx.tx.QueryRow(ctx, `
SELECT active_session_id, counter::bigint FROM agent_progress_checkpoints
WHERE (org_id, agent_id, trust_generation, enrollment_generation) = ($1,$2,$3,$4)`, postgresID(tx.key.OrganizationID),
		postgresID(agent), signedStepGeneration(trust), signedStepGeneration(enrollment)).Scan(&session, &counter)
	return session.Bytes, unsignedCounter(counter), rowError("could not read the agent's active session", err)
}

// CertifiedKeys lists the identity keys this signer certified for an agent in
// one enrollment. A revoked certificate no longer vouches for its reports.
func (tx *SigningStepTx) CertifiedKeys(ctx context.Context, agent ports.ID, trust, enrollment uint64) ([][ed25519.PublicKeySize]byte, error) {
	rows, err := tx.tx.Query(ctx, `
SELECT certificate_chain_der FROM agent_certificates
WHERE (org_id, agent_id, trust_generation, enrollment_generation) = ($1,$2,$3,$4)
  AND activated_at IS NOT NULL AND revoked_at IS NULL`, postgresID(tx.key.OrganizationID), postgresID(agent),
		signedStepGeneration(trust), signedStepGeneration(enrollment))
	if err != nil {
		return nil, databaseError("could not read certified agent keys", err)
	}
	defer rows.Close()
	var keys [][ed25519.PublicKeySize]byte
	for rows.Next() {
		var der []byte
		if err := rows.Scan(&der); err != nil {
			return nil, databaseError("could not read a certified agent key", err)
		}
		if key, err := leafIdentityKey(der); err == nil && !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys, databaseError("could not finish certified agent keys", rows.Err())
}
