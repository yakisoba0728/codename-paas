package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type ManagedStepEvidence struct {
	Phase                                                                                            model.OperationPhase
	Action                                                                                           model.Action
	Project, Environment, Plan, Principal, Credential, Group, Resource, Placement, Service, Revision ports.ID
	Application, Observation, VerifiedBuild, PullVersion, PullSecret                                 ports.ID
	PullDelivery                                                                                     bool
	RuntimeSecrets                                                                                   DockerSecretBindings
	PlanDigest, ImageDigest                                                                          work.Digest
	Port                                                                                             int32
	Repository                                                                                       string
	Policy, Generation, ApplicationGeneration, RestartOrdinal, PreviousOrdinal                       uint64
	ActorKind                                                                                        string
	Slot, Replicas                                                                                   uint32
	Lease                                                                                            ports.LeaseFence
	Target, Agent                                                                                    ports.ID
	Input                                                                                            []byte
	Fence, Enrollment                                                                                uint64
	Nonce                                                                                            [32]byte
	Issued, Expires                                                                                  time.Time
	UnsignedPredecessors                                                                             bool
	Signature                                                                                        []byte
	SigningKeyID                                                                                     string
	Stage                                                                                            RolloutStage
	LogicalStep                                                                                      work.StepNumber
	Limits                                                                                           releases.Limits
	Routes                                                                                           uint32
	Shift                                                                                            DockerRouteShift
	HasShift                                                                                         bool
	// CurrentAuthority reports that the principal and operation phase still
	// allow a new effect. Without it only a discard may be signed.
	CurrentAuthority bool
}

type SigningStepTx struct {
	tx           pgx.Tx
	installation ports.ID
	key          ports.StepKey
	builder      *PendingBuildEvidence
	adoption     work.ID
}

func (store *Store) InSigningStep(ctx context.Context, installation ports.ID, key ports.StepKey, run func(*SigningStepTx) error) error {
	if store.role != Signer || installation == (ports.ID{}) || key.OrganizationID == (ports.ID{}) {
		return ErrTenantScope
	}
	return store.inTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{
			OrgID: postgresID(key.OrganizationID), InstallationID: postgresID(installation),
		}); err != nil {
			return databaseError("could not bind work signer scope", err)
		}
		if err := q.ShareTrustLock(ctx, postgresID(installation)); err != nil {
			return databaseError("could not lock signing installation", err)
		}
		if err := lockNodeRevocation(ctx, tx, key.OrganizationID, false); err != nil {
			return err
		}
		if logical, grouped := dockerSigningGroup(key.Step); grouped {
			round := key
			round.Step = logical
			if err := q.LockStepSigning(ctx, sqlgen.LockStepSigningParams(stepParams(round))); err != nil {
				return databaseError("could not lock Docker prepare signing", err)
			}
		}
		if err := q.LockStepSigning(ctx, sqlgen.LockStepSigningParams(stepParams(key))); err != nil {
			return databaseError("could not lock signing step", err)
		}
		return run(&SigningStepTx{tx: tx, installation: installation, key: key})
	})
}

const signingPrincipalJoins = `
LEFT JOIN memberships AS m ON (m.org_id,m.user_id) = (o.org_id,a.principal_user_id)
LEFT JOIN human_sessions AS h ON (h.id,h.user_id) = (a.principal_session_id,a.principal_user_id)
LEFT JOIN api_tokens AS token ON (token.org_id,token.id,token.issued_by) = (a.org_id,a.principal_token_id,a.principal_user_id)
LEFT JOIN users AS u ON u.id = a.principal_user_id
`

// Credential expiration is checked at acceptance. Revocation and the current
// issuer, trust and organization policy still apply before each signature.
const managedSigningPrincipal = `
    (o.authority = 'managed' AND a.authority = 'managed' AND a.authorized_by = u.id
     AND a.plan_digest = p.plan_digest AND p.actor_id = o.actor_id
     AND m.role = 'admin' AND m.revoked_at IS NULL AND u.disabled_at IS NULL
     AND ((p.actor_kind = 'human' AND o.actor_id = u.id AND h.id = o.authority_ref
           AND h.revoked_at IS NULL AND h.credential_generation = u.credential_generation
           AND h.trust_generation = o.trust_generation)
       OR (p.actor_kind = 'ai' AND token.kind = 'ai' AND token.id = o.actor_id AND token.id = o.authority_ref
           AND token.revoked_at IS NULL AND token.credential_generation = u.credential_generation
           AND token.trust_generation = o.trust_generation AND NOT org.ai_write_disabled)))
`

// approvedSigningPrincipal is the approval the operation was accepted with.
// It still holds after the principal is revoked or the policy changes.
const approvedSigningPrincipal = `
    (o.authority = 'managed' AND a.authority = 'managed' AND a.authorized_by = a.principal_user_id
     AND a.plan_digest = p.plan_digest AND p.actor_id = o.actor_id
     AND ((p.actor_kind = 'human' AND o.actor_id = a.principal_user_id AND a.principal_session_id = o.authority_ref)
       OR (p.actor_kind = 'ai' AND a.principal_token_id = o.actor_id AND a.principal_token_id = o.authority_ref)))
`

const triggerSigningPrincipal = `(o.authority = 'github-trigger' AND p.actor_kind = 'trigger' AND a.authorized_by = o.actor_id
        AND observed.id IS NOT NULL AND (` + approvedGitArtifact + `))`

// currentStepAuthority is the authority a step needs at the time it is signed
// beyond the current policy: the current principal, and for a Drain step an
// operation that has shifted. Only the retirement of the run's own failed
// candidate goes ahead without it, on the original approval and the signer's
// discard evidence (D-012, E2E-09 ruling: a system compensation is not held).
// The current policy generation is part of that authority. A discard signed
// without it carries the generation of the node's session instead, which the
// signer checks against the node (failed-candidate follow-up ruling R-1).
const currentStepAuthority = `((stage.phase <> 3 OR o.phase IN ('Shift', 'Drain'))
  AND o.policy_generation = greatest(org.policy_generation, env.policy_generation)
  AND intent.policy_generation = o.policy_generation
  AND (` + managedSigningPrincipal + ` OR ` + triggerSigningPrincipal + `))`

var managedStepEvidence = `
SELECT o.project_id, o.environment_id, p.id, o.actor_id, coalesce(h.id, token.id), observed.id, build.id, placement.group_id, application.id, placement.id,
       service.id, revision.id, p.plan_digest::bytea, artifact.digest::bytea, intent.resource_id,
       image.repository, backend.number, intent.policy_generation::bigint,
       intent.resource_generation::bigint, application.generation::bigint, p.actor_kind::text, coalesce(stage.slot, 1)::integer,
       step.lease_holder, step.lease_fence::bigint, step.attempt, step.lease_expires_at, step.work_digest::bytea,
       intent.target_id, intent.agent_id, intent.canonical_input, intent.resource_fence::bigint,
       intent.enrollment_generation::bigint, intent.nonce, intent.issued_at, intent.expires_at, signed.signature, signed.key_id, o.phase::text, o.action,
       COALESCE(restart.issued_ordinal, 0)::bigint, COALESCE(restart.previous_ordinal, 0)::bigint,
       stage.phase, coalesce(rollout.min_ready, -1), coalesce(rollout.drain, -1),
       routed.count, approved_shift.route_id IS NOT NULL, shift.id, shift.selected_group_id, shift.target,
       shift.agent, shift.route_generation, shift.enrollment_generation, shift.host, approved_shift.profile,
       ` + dockerShiftStep + `,stage.logical_step,
       NOT EXISTS (
           SELECT FROM signed_envelopes AS previous
           JOIN step_signing_intents AS prior USING (org_id, operation_id, step_no, sequence_no)
           WHERE (prior.org_id, prior.operation_id, prior.step_no) = (step.org_id, step.operation_id, step.step_no)
             AND prior.attempt < step.attempt
       ) AS unsigned_predecessors,pull.version_id,pull_version.secret_id,stage.pull_delivery,placement.desired_replicas,
       coalesce(` + currentStepAuthority + `, false)
FROM operations AS o
JOIN operation_steps AS step ON (step.org_id, step.operation_id, step.step_no) = (o.org_id, o.id, $3)
JOIN operation_authorizations AS a ON (a.org_id, a.operation_id, a.authority) = (o.org_id, o.id, o.authority)
JOIN change_plans AS p ON (p.org_id, p.id, p.plan_digest) = (o.org_id, o.plan_id, o.plan_digest)
` + dockerStageSQL("$6", approvedRestartTargets) + `
LEFT JOIN approved_restart_steps AS restart
  ON (restart.org_id, restart.plan_id, restart.plan_digest, restart.step_no)
   = (o.org_id, o.plan_id, o.plan_digest, stage.target_index)
  AND (stage.phase = 2 OR restart.target_id = step.target_id)
  AND o.action = 'planAppRestart'
` + approvedRolloutReleaseJoin + `
LEFT JOIN LATERAL (
    SELECT chosen.placement_id
    FROM release_placements AS chosen
    WHERE (chosen.org_id, chosen.release_id) = (o.org_id, o.release_id)
    ORDER BY chosen.placement_id OFFSET stage.target_index LIMIT 1
) AS released ON true
JOIN organizations AS org ON org.id = o.org_id
JOIN installations AS i ON i.id = $4
JOIN environments AS env ON (env.org_id, env.id) = (o.org_id, o.environment_id)
` + signingPrincipalJoins + `JOIN applications AS application ON (application.org_id, application.project_id, application.environment_id, application.id)
  = (o.org_id, o.project_id, o.environment_id, ` + approvedRolloutApplication + `)
JOIN revisions AS revision ON (revision.org_id, revision.application_id) = (application.org_id, application.id)
  AND (revision.id = restart.revision_id
       OR (o.action = 'planAppDeploy' AND (revision.id::text = p.typed_input->>'revisionRef'
           OR (p.typed_input ? 'oci' AND (revision.origin_operation_id = o.id AND revision.origin_plan_id = p.id
               OR revision.id = release.revision_id))
           OR (` + approvedGitRevision + `)))
       OR (o.action IN ('planReleaseRollback','planResolveHeldOperation') AND revision.id = release.revision_id))
JOIN revision_artifacts AS ra ON (ra.org_id, ra.revision_id) = (revision.org_id, revision.id)
JOIN artifact_submissions AS artifact ON (artifact.org_id, artifact.id) = (ra.org_id, ra.artifact_id)
JOIN registry_accounts AS registry ON (registry.org_id, registry.id) = (artifact.org_id, artifact.registry_id)
` + registryPullApprovalJoin + `
LEFT JOIN verified_builder_evidence AS build
  ON (build.org_id,build.operation_id,build.source_id,build.verified_commit,build.image_digest)
   = (o.org_id,o.id,application.source_id,revision.source_sha,artifact.digest)
LEFT JOIN source_connections AS source
  ON (source.org_id,source.id) = (build.org_id,build.source_id)
  AND build.approved_ref = CASE WHEN left(source.approved_branch,11) = 'refs/heads/' THEN source.approved_branch
                              ELSE 'refs/heads/' || source.approved_branch END
  AND source.generation::text = p.runbuild_source->'Git'->>'Generation'
  AND source.repository_id::text = p.runbuild_source->'Git'->>'Repository'
  AND source.github_installation_id::text = p.runbuild_source->'Git'->>'Installation'
  AND source.private_key_version_id::text = p.runbuild_source->'Git'->>'AppKey'
  AND EXISTS (
      SELECT FROM secret_versions AS v JOIN secret_refs AS ref ON (ref.org_id,ref.id) = (v.org_id,v.secret_id)
      WHERE (v.org_id,v.id) = (source.org_id,source.private_key_version_id)
        AND v.purpose = 'source-key' AND v.revoked_at IS NULL AND ref.archived_at IS NULL AND NOT ref.needs_review
  )
LEFT JOIN trigger_observations AS observed
  ON o.authority = 'github-trigger'
  AND (observed.org_id,observed.id,observed.source_id,observed.source_ref,observed.observed_sha)
    = (o.org_id,o.trigger_ref,source.id,build.approved_ref,build.verified_commit)
  AND observed.id = o.authority_ref AND observed.source_ref = p.typed_input->'head'->>'Ref'
JOIN placements AS placement ON (placement.org_id, placement.application_id) = (application.org_id, application.id)
  AND placement.id::text = CASE WHEN o.action = 'planAppRestart' THEN restart.placement_id::text
                                WHEN o.release_id IS NOT NULL THEN released.placement_id::text
                                ELSE p.typed_input->'placementRefs'->>stage.target_index END
JOIN services AS service ON (service.org_id, service.id) = (placement.org_id, placement.service_id)
LEFT JOIN assignments AS slot_assignment
  ON (slot_assignment.org_id, slot_assignment.placement_id, slot_assignment.slot, slot_assignment.active_group_id)
   = (placement.org_id, placement.id, stage.slot, placement.group_id)
` + rolloutLimitsJoin + revisionImageJoin + dockerRouteShiftJoin + `
JOIN placement_group_grants AS grant_row ON (grant_row.org_id, grant_row.project_id, grant_row.environment_id, grant_row.group_id)
  = (o.org_id, o.project_id, o.environment_id, placement.group_id)
JOIN placement_group_targets AS member ON (member.org_id, member.group_id, member.target_id)
  = (placement.org_id, placement.group_id, step.target_id)
JOIN targets AS target ON (target.org_id, target.id) = (member.org_id, member.target_id)
JOIN step_signing_intents AS intent ON (intent.org_id, intent.operation_id, intent.step_no, intent.attempt)
  = (step.org_id, step.operation_id, step.step_no, step.attempt)
JOIN resource_fences AS fence ON (fence.org_id, fence.target_id, fence.resource_id)
  = (o.org_id, member.target_id, intent.resource_id)
LEFT JOIN signed_envelopes AS signed ON (signed.org_id, signed.operation_id, signed.step_no, signed.sequence_no) = (intent.org_id, intent.operation_id, intent.step_no, intent.sequence_no)
WHERE o.org_id = $1 AND o.id = $2 AND o.trust_generation = $5 AND i.trust_generation = o.trust_generation
  AND NOT (i.issuance_locked OR i.restore_locked OR i.upgrade_failed_locked) AND ((stage.phase = 0 AND o.phase IN ('Queued', 'Prepare', 'Drain')) OR (stage.phase = 2 AND o.phase IN ('Verify', 'Shift')) OR (stage.phase = 3 AND o.phase IN ('Prepare', 'Verify', 'Shift', 'Drain')))
  AND o.cancel_requested_at IS NULL AND step.lease_expires_at > statement_timestamp() AND step.completed_at IS NULL
  AND o.action IN ('planAppDeploy', 'planAppRestart', 'planReleaseRollback','planResolveHeldOperation') AND o.scope_kind = 'environment'
  AND p.phase = 'Applied' AND p.action = o.action AND p.subject_id = o.subject_id AND p.actor_id = o.actor_id
  AND (p.project_id,p.environment_id) = (o.project_id,o.environment_id)
  AND p.trust_generation = o.trust_generation AND p.base_policy_generation = o.policy_generation
  AND a.policy_generation = o.policy_generation
  AND (stage.phase = 3 OR o.policy_generation = greatest(org.policy_generation, env.policy_generation))
  AND (` + approvedSigningPrincipal + ` OR ` + triggerSigningPrincipal + `)
  AND (stage.phase = 3 OR ` + currentStepAuthority + `)
  AND (stage.phase = 2 OR placement.server_pin IS NULL OR placement.server_pin = target.server_id)
  AND (CASE WHEN stage.slot IS NULL THEN placement.desired_replicas = 1
       ELSE coalesce(` + approvedDockerSlot("slot_assignment") + `
         AND (stage.phase = 2 OR slot_assignment.target_id = step.target_id), false) END)
  AND member.runtime = 'docker'
  AND application.archived_at IS NULL
  AND (stage.phase <> 0 OR stage.pull_step = (pull.version_id IS NOT NULL))
` + dockerRevisionImage + approvedRolloutGeneration + registryPullApprovalPredicate + `
  AND (o.release_id IS NULL OR revision.id = release.revision_id)
  AND (
    (o.action = 'planReleaseRollback' AND o.release_id IS NOT NULL
      AND p.typed_input->>'placementRef' = placement.id::text
      AND coalesce(p.typed_input->>'revisionRef', revision.id::text) = revision.id::text)
    OR ` + heldRollbackRuntimeApproval + `
    OR ` + heldChangedShiftRuntimeApproval + `
    OR (o.action = 'planAppRestart' AND o.release_id IS NULL AND placement.issued_restart_ordinal > 0
      AND restart.issued_ordinal = placement.issued_restart_ordinal
      AND NOT restart.interrupts AND service.availability = 'replicated')
    OR (o.action = 'planAppDeploy' AND (p.typed_input ? 'revisionRef' OR (
      p.typed_input->'oci'->>'digest' = 'sha256:' || encode(artifact.digest::bytea, 'hex')
      AND coalesce(p.typed_input->'oci'->>'registryRef', application.registry_id::text) = registry.id::text
    ) OR ((` + approvedGitArtifact + `) AND source.id IS NOT NULL
          AND registry.generation::text = p.runbuild_source->>'RegistryGeneration'
          AND registry.origin || '/' || registry.repository = p.runbuild_source->>'Repository')))
  )
  AND intent.resource_id = CASE WHEN stage.phase = 2 THEN shift.id WHEN stage.lifecycle THEN service.id ELSE application.id END
  AND (stage.phase <> 2 OR (intent.target_id = shift.target AND intent.agent_id = shift.agent))
  AND intent.resource_generation = CASE WHEN stage.phase = 2 THEN shift.route_generation ELSE application.generation::bigint END
  AND intent.resource_fence = fence.fence_token AND fence.resource_generation = intent.resource_generation
  AND fence.work_digest = step.work_digest AND intent.lease_fence = step.lease_fence
  AND intent.trust_generation = o.trust_generation
  AND (intent.policy_generation = o.policy_generation OR (stage.phase = 3 AND intent.policy_generation > o.policy_generation))
  AND intent.role = CASE WHEN stage.phase = 2 THEN 'edge'::agent_role ELSE 'workload'::agent_role END AND intent.sequence_no = intent.attempt
  AND intent.authorized_action = CASE WHEN stage.pull_delivery OR $7::boolean THEN 'DeliverSecret'
      ELSE CASE stage.phase WHEN 0 THEN 'EnsureRevision' WHEN 2 THEN 'ApplyRoute' WHEN 3 THEN 'RetireRevision' END END
  AND (NOT stage.pull_delivery OR (intent.delivery_secret_id,intent.delivery_secret_version_id,intent.delivery_purpose)
        =(pull_version.secret_id,pull.version_id,'registry-pull'))
  AND (stage.phase = 2 OR pull.version_id IS NULL AND NOT EXISTS (
      SELECT FROM approved_docker_placement_members approved
      WHERE (approved.org_id,approved.operation_id,approved.placement_id)=(o.org_id,o.id,placement.id)
  ) OR EXISTS (
      SELECT FROM approved_docker_placement_members approved
      JOIN placement_groups chosen ON (chosen.org_id,chosen.id,chosen.generation)=(placement.org_id,placement.group_id,approved.group_generation)
      WHERE (approved.org_id,approved.operation_id,approved.placement_id,approved.target_id,approved.target_generation,
             approved.agent_id,approved.enrollment_generation)
          =(o.org_id,o.id,placement.id,target.id,target.generation,intent.agent_id,intent.enrollment_generation)
  ))
  AND NOT EXISTS (SELECT FROM service_volume_mounts v WHERE v.org_id = service.org_id AND v.service_id = service.id)
  AND (NOT $7::boolean OR (` + dockerRuntimeDeliveryAuthority + `))
LIMIT 2`

func (tx *SigningStepTx) Evidence(ctx context.Context) (ManagedStepEvidence, error) {
	e, err := tx.evidence(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedStepEvidence{}, ErrNotFound
	}
	return e, databaseError("could not read managed signing evidence", err)
}

func (tx *SigningStepTx) evidence(ctx context.Context) (ManagedStepEvidence, error) {
	var e ManagedStepEvidence
	var project, env, plan, principal, credential, observation, verifiedBuild, group, app, resource, placement, service, revision, holder, target, agent pgtype.UUID
	var planDigest, imageDigest, nonce, digest []byte
	var policy, generation, applicationGeneration, lease, fence, enrollment, restartOrdinal, previousOrdinal int64
	var slot, attempt, stage, minReady, drain, routes, replicas int32
	var shift dockerRouteShiftFields
	var logicalStep int32
	var signedKey pgtype.Text
	var pullVersion, pullSecret pgtype.UUID
	var expires time.Time
	if err := tx.bindSigningIssuer(ctx); err != nil {
		return e, err
	}
	stageStep, secretDelivery := dockerSigningStage(tx.key.Step)
	rows, err := tx.tx.Query(ctx, managedStepEvidence, postgresID(tx.key.OrganizationID), postgresID(ports.ID(tx.key.OperationID)),
		signedStepNumber(uint32(tx.key.Step)), postgresID(tx.installation), signedStepGeneration(uint64(tx.key.TrustGeneration)),
		signedStepNumber(uint32(stageStep)), secretDelivery)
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
	err = rows.Scan(&project, &env, &plan, &principal, &credential, &observation, &verifiedBuild, &group, &app, &placement, &service, &revision,
		&planDigest, &imageDigest, &resource, &e.Repository, &e.Port, &policy, &generation, &applicationGeneration, &e.ActorKind, &slot,
		&holder, &lease, &attempt, &expires, &digest, &target, &agent, &e.Input, &fence, &enrollment, &nonce,
		&e.Issued, &e.Expires, &e.Signature, &signedKey, &e.Phase, &e.Action, &restartOrdinal, &previousOrdinal,
		&stage, &minReady, &drain, &routes,
		&e.HasShift, &shift.ID, &shift.Group, &shift.Target, &shift.Agent, &shift.Generation, &shift.Enrollment, &shift.Host, &shift.Profile,
		&shift.Step, &logicalStep, &e.UnsignedPredecessors, &pullVersion, &pullSecret, &e.PullDelivery, &replicas,
		&e.CurrentAuthority)
	if err != nil {
		return e, err
	}
	if rows.Next() || len(planDigest) != 32 || len(imageDigest) != 32 || len(digest) != 32 || len(nonce) != 32 {
		return e, pgx.ErrNoRows
	}
	e.Project, e.Environment, e.Plan, e.Principal, e.Credential = project.Bytes, env.Bytes, plan.Bytes, principal.Bytes, credential.Bytes
	e.Observation, e.VerifiedBuild = observation.Bytes, verifiedBuild.Bytes
	e.Group, e.Resource, e.Placement, e.Service, e.Revision = group.Bytes, resource.Bytes, placement.Bytes, service.Bytes, revision.Bytes
	e.Application, e.Target, e.Agent = app.Bytes, target.Bytes, agent.Bytes
	e.PlanDigest, e.ImageDigest, e.Nonce = work.Digest(planDigest), work.Digest(imageDigest), [32]byte(nonce)
	e.Policy, e.Generation, e.Fence, e.Enrollment, e.Slot = unsignedCounter(policy), unsignedCounter(generation), unsignedCounter(fence), unsignedCounter(enrollment), unsignedStepNumber(slot)
	e.Lease = ports.LeaseFence{Key: tx.key, Token: work.ResourceFence(unsignedCounter(lease)), Attempt: unsignedStepNumber(attempt), ExpiresAt: expires, WorkDigest: work.Digest(digest)}
	e.Lease.Key.HolderID = holder.Bytes
	e.RestartOrdinal, e.PreviousOrdinal = unsignedCounter(restartOrdinal), unsignedCounter(previousOrdinal)
	if e.Action == "planAppRestart" && e.PreviousOrdinal >= e.RestartOrdinal {
		return e, pgx.ErrNoRows
	}
	e.ApplicationGeneration = unsignedCounter(applicationGeneration)
	e.SigningKeyID = signedKey.String
	e.PullVersion, e.PullSecret = pullVersion.Bytes, pullSecret.Bytes
	e.Shift = shift.shift()
	e.LogicalStep = work.StepNumber(unsignedStepNumber(logicalStep))
	e.Stage, e.Routes = RolloutStage(unsignedStepNumber(stage)), unsignedStepNumber(routes)
	e.Replicas = unsignedStepNumber(replicas)
	if e.Slot == 0 || e.Replicas == 0 || e.Slot > e.Replicas {
		return e, pgx.ErrNoRows
	}
	if e.Limits, err = rolloutLimits(minReady, drain, releases.MaxDrainTimeout); err != nil {
		return e, pgx.ErrNoRows
	}
	return e, rows.Err()
}

func (tx *SigningStepTx) Agent(agent ports.ID) *AgentTx {
	return &AgentTx{tx: tx.tx, scope: AgentScope{Installation: tx.installation, Org: tx.key.OrganizationID, Agent: agent}}
}

func (tx *SigningStepTx) StoreSignature(ctx context.Context, sequence uint64, key string, signature []byte) error {
	_, err := tx.tx.Exec(ctx, `INSERT INTO signed_envelopes (org_id, operation_id, step_no, sequence_no, key_id, signature)
VALUES ($1,$2,$3,$4,$5,$6)`, postgresID(tx.key.OrganizationID), postgresID(ports.ID(tx.key.OperationID)),
		signedStepNumber(uint32(tx.key.Step)), signedStepGeneration(sequence), key, signature)
	if err != nil {
		return databaseError("could not persist signed envelope", err)
	}
	return tx.recordTransitionUse(ctx, sequence)
}

// ReadinessReports returns the stored ready reports of the candidate a step of this operation prepared, newest first.
func (tx *SigningStepTx) ReadinessReports(ctx context.Context, prepared work.StepNumber, target ports.ID) ([]ReadinessReport, error) {
	return tx.ReadinessReportsFor(ctx, work.ID(tx.key.OperationID), prepared, target)
}

func (tx *SigningStepTx) ReadinessReportsFor(ctx context.Context, operation work.ID, prepared work.StepNumber, target ports.ID) ([]ReadinessReport, error) {
	return readReadinessReports(ctx, tx.tx, postgresID(tx.key.OrganizationID), postgresID(operation),
		postgresID(target), signedStepNumber(uint32(prepared)))
}
