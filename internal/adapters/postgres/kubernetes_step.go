package postgres

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// KubernetesStep is the worker's reading of one connector step. The signer
// derives the same facts on its own before it signs.
type KubernetesStep struct {
	Project, Environment, Application, Service, Revision, Placement, Target, Agent ports.ID
	Namespace, Repository                                                          string
	Port                                                                           uint32
	ImageDigest                                                                    work.Digest
	Policy, Generation, Enrollment                                                 uint64
}

const kubernetesStepInput = `
SELECT o.project_id, o.environment_id, app.id, service.id, revision.id, placement.id, target.id, agent.id,
       binding.namespace::text, registry.repository, artifact.digest::bytea,
       CASE WHEN revision.immutable_spec->>'port' ~ '^[0-9]{1,5}$' THEN (revision.immutable_spec->>'port')::integer ELSE 0 END,
       o.policy_generation::bigint, app.generation::bigint, agent.enrollment_generation::bigint
FROM operations AS o
JOIN change_plans AS p ON (p.org_id, p.id, p.plan_digest) = (o.org_id, o.plan_id, o.plan_digest)
JOIN applications AS app ON (app.org_id, app.id) = (o.org_id, o.subject_id)
JOIN placements AS placement ON (placement.org_id, placement.application_id) = (app.org_id, app.id)
JOIN services AS service ON (service.org_id, service.id) = (placement.org_id, placement.service_id)
JOIN placement_group_targets AS member ON (member.org_id, member.group_id) = (placement.org_id, placement.group_id)
JOIN targets AS target ON (target.org_id, target.id) = (member.org_id, member.target_id)
JOIN cluster_bindings AS binding ON (binding.org_id, binding.project_id, binding.environment_id, binding.cluster_id)
    = (o.org_id, o.project_id, o.environment_id, target.cluster_id)
JOIN agents AS agent ON (agent.org_id, agent.target_id) = (target.org_id, target.id)
JOIN revisions AS revision ON (revision.org_id, revision.application_id) = (app.org_id, app.id)
    AND (revision.id::text = p.typed_input->>'revisionRef'
         OR (revision.origin_operation_id = o.id AND revision.origin_plan_id = p.id AND p.typed_input ? 'oci'))
JOIN revision_artifacts AS ra ON (ra.org_id, ra.revision_id) = (revision.org_id, revision.id)
JOIN artifact_submissions AS artifact ON (artifact.org_id, artifact.id) = (ra.org_id, ra.artifact_id)
JOIN registry_accounts AS registry ON (registry.org_id, registry.id) = (artifact.org_id, artifact.registry_id)
WHERE o.org_id = $1 AND o.id = $2 AND o.trust_generation = $3 AND placement.id = $4
  AND o.authority = 'managed' AND o.action = 'planAppDeploy' AND o.scope_kind = 'environment' AND p.phase = 'Applied'
  AND p.typed_input->'placementRefs' ? placement.id::text
  AND revision.immutable_spec->>'port' = service.spec->>'port'
  AND revision.immutable_spec->>'repository' = registry.repository
  AND placement.desired_replicas = 1 AND member.runtime = 'kubernetes' AND target.runtime = 'kubernetes'
  AND agent.approved_at IS NOT NULL AND agent.revoked_at IS NULL AND agent.trust_generation = o.trust_generation
  AND agent.approved_roles = ARRAY['cluster-connector']::agent_role[]
LIMIT 2`

// PrepareKubernetesStep leases one connector step and records its signing intent.
func (store *Store) PrepareKubernetesStep(ctx context.Context, key ports.StepKey, placement ports.ID, action work.ActionKind,
	input func(KubernetesStep) ([]byte, work.Digest, error)) (ports.LeaseFence, error) {
	authorized := kubernetesIntentAction(action)
	if key.HolderID == (work.ID{}) || placement == (work.ID{}) || authorized == "" {
		return ports.LeaseFence{}, errcode.WORK001
	}
	var fence ports.LeaseFence
	var held bool
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		if _, err := store.lockOperation(ctx, q, key); err != nil {
			return err
		}
		source, err := loadKubernetesStep(ctx, tx, key, placement)
		if err != nil {
			return err
		}
		raw, digest, err := input(source)
		if err != nil {
			return err
		}
		if err := databaseError("could not materialize connector step", q.InsertWorkStep(ctx, sqlgen.InsertWorkStepParams{
			OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID)), StepNo: signedStepNumber(uint32(key.Step)),
			Digest: digest[:], TargetID: postgresID(source.Target), AgentID: postgresID(source.Agent),
		})); err != nil {
			return err
		}
		fence, err = store.acquireStep(ctx, q, key)
		if errors.Is(err, errcode.WORK002) {
			held = true
			return nil
		}
		if err != nil {
			return err
		}
		if fence.WorkDigest != digest {
			return errcode.WORK001
		}
		return insertStepIntent(ctx, tx, fence, stepIntent{
			Target: source.Target, Agent: source.Agent, Resource: source.Service, Generation: source.Generation,
			Policy: source.Policy, Enrollment: source.Enrollment, Role: "cluster-connector", Action: authorized,
		}, raw)
	})
	if err == nil && held {
		err = errcode.WORK002
	}
	return fence, err
}

func kubernetesIntentAction(action work.ActionKind) string {
	switch action {
	case work.ActionEnsureRevision:
		return "EnsureRevision"
	case work.ActionRetireRevision:
		return "RetireRevision"
	default:
		return ""
	}
}

func loadKubernetesStep(ctx context.Context, tx pgx.Tx, key ports.StepKey, placementID ports.ID) (KubernetesStep, error) {
	var step KubernetesStep
	var project, env, app, service, revision, placement, target, agent pgtype.UUID
	var digest []byte
	var port int32
	var policy, generation, enrollment int64
	rows, err := tx.Query(ctx, kubernetesStepInput, postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID)),
		signedStepGeneration(uint64(key.TrustGeneration)), postgresID(placementID))
	if err != nil {
		return step, databaseError("could not load planned connector step", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return step, databaseError("could not load planned connector step", err)
		}
		return step, errcode.WORK001
	}
	if err := rows.Scan(&project, &env, &app, &service, &revision, &placement, &target, &agent, &step.Namespace, &step.Repository,
		&digest, &port, &policy, &generation, &enrollment); err != nil {
		return step, databaseError("could not read planned connector step", err)
	}
	if rows.Next() || len(digest) != len(step.ImageDigest) || port <= 0 || port > 65535 {
		return step, errcode.WORK001
	}
	step.Project, step.Environment, step.Application, step.Service = project.Bytes, env.Bytes, app.Bytes, service.Bytes
	step.Revision, step.Placement, step.Target, step.Agent = revision.Bytes, placement.Bytes, target.Bytes, agent.Bytes
	step.Port, step.ImageDigest = unsignedStepNumber(port), work.Digest(digest)
	step.Policy, step.Generation, step.Enrollment = unsignedCounter(policy), unsignedCounter(generation), unsignedCounter(enrollment)
	return step, databaseError("could not finish planned connector step", rows.Err())
}

type stepIntent struct {
	Target, Agent, Resource        ports.ID
	Generation, Policy, Enrollment uint64
	Role, Action                   string
}

// insertStepIntent claims the resource fence and records the proposal for the signer.
// At an unchanged resource generation the fence passes to a different work only
// after the node settled the holder, so two stages never overlap on one resource.
func insertStepIntent(ctx context.Context, tx pgx.Tx, fence ports.LeaseFence, intent stepIntent, raw []byte) error {
	key := fence.Key
	var resourceFence int64
	err := tx.QueryRow(ctx, `
INSERT INTO resource_fences (org_id, target_id, resource_id, resource_generation, fence_token, work_digest)
VALUES ($1,$2,$3,$4,1,$5)
ON CONFLICT (org_id, target_id, resource_id) DO UPDATE
SET resource_generation = excluded.resource_generation, fence_token = resource_fences.fence_token + 1, work_digest = excluded.work_digest
WHERE resource_fences.resource_generation < excluded.resource_generation
   OR (resource_fences.resource_generation = excluded.resource_generation AND EXISTS (
        SELECT FROM step_signing_intents AS prior
        WHERE (prior.org_id, prior.target_id, prior.resource_id) = ($1,$2,$3)
          AND prior.resource_fence = resource_fences.fence_token AND prior.work_digest = resource_fences.work_digest
          AND CASE WHEN prior.work_digest = excluded.work_digest
              THEN (prior.operation_id, prior.step_no, prior.attempt) = ($6,$7,$8-1)
              ELSE EXISTS (
                  SELECT FROM work_receipts AS receipt
                  WHERE (receipt.org_id, receipt.operation_id, receipt.step_no, receipt.sequence_no)
                      = (prior.org_id, prior.operation_id, prior.step_no, prior.sequence_no)
                    AND receipt.phase IN ('Completed', 'Rejected'))
              END))
RETURNING fence_token::bigint`, postgresID(key.OrganizationID), postgresID(intent.Target), postgresID(intent.Resource),
		signedStepGeneration(intent.Generation), fence.WorkDigest[:], postgresID(ports.ID(key.OperationID)),
		signedStepNumber(uint32(key.Step)), signedStepNumber(fence.Attempt)).Scan(&resourceFence)
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.WORK001
	}
	if err != nil {
		return databaseError("could not claim resource fence", err)
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	issued := time.Now().UTC().Truncate(time.Microsecond)
	expires := min(25*time.Second, fence.ExpiresAt.Sub(issued))
	_, err = tx.Exec(ctx, `
INSERT INTO step_signing_intents (org_id, operation_id, step_no, sequence_no, attempt, target_id, agent_id, role,
 resource_id, resource_generation, resource_fence, work_digest, nonce, authorized_action, canonical_input,
 issued_at, expires_at, policy_generation, enrollment_generation, trust_generation, lease_fence)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::agent_role,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
		postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID)), signedStepNumber(uint32(key.Step)),
		signedStepGeneration(uint64(fence.Attempt)), signedStepNumber(fence.Attempt), postgresID(intent.Target), postgresID(intent.Agent),
		intent.Role, postgresID(intent.Resource), signedStepGeneration(intent.Generation), resourceFence, fence.WorkDigest[:], nonce[:],
		intent.Action, raw, issued, issued.Add(expires), signedStepGeneration(intent.Policy), signedStepGeneration(intent.Enrollment),
		signedStepGeneration(uint64(key.TrustGeneration)), signedStepGeneration(uint64(fence.Token)))
	return databaseError("could not record proposed work intent", err)
}

// SettleKubernetesCommand records a connector command that carries no node work
// of its own and enqueues the stage after it in the same transaction.
func (store *Store) SettleKubernetesCommand(ctx context.Context, scope model.TenantScope, app work.ID, key ports.StepKey, token releases.Token) error {
	if store.role != Worker || scope.Kind() != work.ScopeEnvironment || scope.Subject().Kind() != model.SubjectSystem ||
		app == (work.ID{}) || scope.Ref().InstallationID != store.installation {
		return ErrTenantScope
	}
	return store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, txn ports.TenantTx) error {
		db := txn.(*tenantTx)
		release := &rolloutReceipt{app: app, position: rolloutPosition(scope.Ref(), app)}
		var err error
		if release.state, err = db.readRollout(ctx, release.position); err != nil {
			return err
		}
		run := release.state.Run
		if run == nil || run.Current == nil || run.Current.Token != token || !settlesWithoutNodeWork(run) {
			return errcode.WORK001
		}
		if err := release.state.Record(releases.Result{Token: token, Effect: releases.Succeeded, ObservedAt: time.Now().UTC()}); err != nil {
			return err
		}
		if err := release.enqueueNext(ctx, db, key); err != nil {
			return err
		}
		payload, err := json.Marshal(release.state)
		if err != nil {
			return err
		}
		return db.writeRollout(ctx, release.position, app, release.state, payload)
	})
}

// settlesWithoutNodeWork lists the connector commands whose effect an earlier
// signed receipt already established. Verify follows the receipt that created
// the candidate, and the node checks readiness itself before it moves the
// selector. Drain and Retire are empty when no earlier revision was serving.
func settlesWithoutNodeWork(run *releases.Run) bool {
	cmd := run.Current
	if cmd.Token.Target.Kind != work.RuntimeKubernetes || cmd.Restart || len(run.Results) == 0 {
		return false
	}
	last := run.Results[len(run.Results)-1]
	if last.Effect != releases.Succeeded || last.Token.Target != cmd.Token.Target || last.Token.Sequence+1 != cmd.Token.Sequence {
		return false
	}
	switch cmd.Token.Phase {
	case releases.Verify:
		return last.Token.Phase == releases.Prepare
	case releases.Drain:
		return last.Token.Phase == releases.VerifyServing
	case releases.Retire:
		return last.Token.Phase == releases.Drain && cmd.Retiring == (releases.Revision{})
	default:
		return false
	}
}
