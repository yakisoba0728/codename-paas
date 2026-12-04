package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type TransitionReview struct {
	Evidence      ports.TransitionAdoptionEvidence
	Role          string
	Floor         uint64
	LeaseUntil    time.Time
	Node          AgentIdentityRow
	PreviousInput []byte
	Reports       []SignedObservation
	RouteGroup    work.ID
	RouteHostname string
	CheckBackend  func(work.ApprovedEndpoint) (RouteBackendReview, error)
}

func (store *Store) ReviewTransition(ctx context.Context, request ports.TransitionAdoptionRequest,
	review func(TransitionReview) (ports.TransitionAdoptionEvidence, error)) (ports.TransitionAdoptionEvidence, error) {
	scope := request.Scope
	if store.role != Signer || scope.InstallationID == (work.ID{}) || scope.OrganizationID == (work.ID{}) ||
		scope.ProjectID == (work.ID{}) || scope.EnvironmentID == (work.ID{}) {
		return ports.TransitionAdoptionEvidence{}, errcode.RUN002
	}
	var result ports.TransitionAdoptionEvidence
	err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{
			OrgID: postgresID(scope.OrganizationID), InstallationID: postgresID(scope.InstallationID),
		}); err != nil {
			return databaseError("could not bind transition review scope", err)
		}
		if err := q.ShareTrustLock(ctx, postgresID(scope.InstallationID)); err != nil {
			return databaseError("could not lock review installation", err)
		}
		var err error
		result, _, err = reviewTransition(ctx, tx, request, review)
		return err
	})
	return result, err
}

func reviewTransition(ctx context.Context, tx pgx.Tx, request ports.TransitionAdoptionRequest,
	review func(TransitionReview) (ports.TransitionAdoptionEvidence, error)) (ports.TransitionAdoptionEvidence, time.Time, error) {
	input, err := readTransitionReview(ctx, tx, request)
	if err != nil {
		return ports.TransitionAdoptionEvidence{}, time.Time{}, err
	}
	result, err := review(input)
	if err != nil {
		return result, time.Time{}, err
	}
	if input.Role == "cluster-connector" {
		_, err = loadPlacedRevision(ctx, tx, request.Scope.OrganizationID, result.Placement, request.Resource, result.Revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return result, time.Time{}, errcode.RUN002
		}
	}
	return result, input.LeaseUntil, err
}

func (store *Store) ConfirmTransition(ctx context.Context, installation work.ID, request ports.TransitionAdoptionConfirmation,
	review func(TransitionReview) (ports.TransitionAdoptionEvidence, error)) error {
	if store.role != Signer || installation == (work.ID{}) || work.ID(request.PlanID) == (work.ID{}) ||
		request.Digest == (work.Digest{}) {
		return errcode.RUN002
	}
	return store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		id := postgresID(work.ID(request.PlanID))
		if err := q.BindObjectIndex(ctx, id); err != nil {
			return databaseError("could not bind the adoption plan index", err)
		}
		org, err := q.PlanOrganization(ctx, id)
		if err != nil {
			return lookupError(err)
		}
		if err := q.BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{OrgID: org, InstallationID: postgresID(installation)}); err != nil {
			return databaseError("could not bind the adoption plan scope", err)
		}
		if err := q.ShareTrustLock(ctx, postgresID(installation)); err != nil {
			return databaseError("could not lock the adoption plan trust", err)
		}
		return confirmTransition(ctx, tx, installation, org, id, request.Digest, review)
	})
}

func confirmTransition(ctx context.Context, tx pgx.Tx, installation work.ID, org, id pgtype.UUID, planDigest work.Digest,
	review func(TransitionReview) (ports.TransitionAdoptionEvidence, error)) error {
	var snapshot ports.TransitionAdoptionRequest
	var project, environment, parent pgtype.UUID
	var raw, reviewed []byte
	var expires time.Time
	err := tx.QueryRow(ctx, `
SELECT p.project_id,p.environment_id,p.subject_id,p.typed_input,p.diff_digest::bytea,p.expires_at
FROM change_plans p
JOIN organizations o ON (o.id,o.installation_id)=(p.org_id,$4)
JOIN installations i ON i.id=o.installation_id AND i.trust_generation=p.trust_generation
WHERE (p.org_id,p.id,p.plan_digest)=($1,$2,$3) AND p.actor_kind='human' AND p.action='planAdoptOperationTransition'
  AND p.phase='Ready' AND p.expires_at>statement_timestamp()`, org, id, planDigest[:], postgresID(installation)).
		Scan(&project, &environment, &parent, &raw, &reviewed, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.PLAN003
	}
	if err != nil {
		return databaseError("could not read the reviewed transition plan", err)
	}
	var input transitionAdoptionInput
	if err := jsonv2.Unmarshal(raw, &input, jsonv2.RejectUnknownMembers(true)); err != nil {
		return errcode.PLAN003
	}
	snapshot.Scope.InstallationID, snapshot.Scope.OrganizationID = installation, org.Bytes
	snapshot.Scope.ProjectID, snapshot.Scope.EnvironmentID = project.Bytes, environment.Bytes
	snapshot.Operation, snapshot.Target, snapshot.Resource = parent.Bytes, input.Target, input.Resource
	evidence, until, err := reviewTransition(ctx, tx, snapshot, review)
	if err != nil {
		return err
	}
	body, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(body)
	if digest != digestValue(reviewed) {
		return errcode.PLAN003
	}
	result, err := tx.Exec(ctx, `
INSERT INTO transition_adoption_verifications (org_id,plan_id,plan_digest,evidence_digest,expires_at)
VALUES ($1,$2,$3,$4,$5) ON CONFLICT (org_id,plan_id) DO UPDATE SET expires_at=excluded.expires_at
WHERE (transition_adoption_verifications.plan_digest,transition_adoption_verifications.evidence_digest)=
      (excluded.plan_digest,excluded.evidence_digest)`, org, id, planDigest[:], digest[:], timestamp(earliestEdgeTime(until, expires)))
	if err != nil {
		return databaseError("could not record the independent transition verification", err)
	}
	if result.RowsAffected() != 1 {
		return errcode.PLAN003
	}
	return nil
}

func readTransitionReview(ctx context.Context, tx pgx.Tx, request ports.TransitionAdoptionRequest) (TransitionReview, error) {
	key := request.Scope
	var result TransitionReview
	result.Evidence.TransitionAdoptionRequest = request
	var active, previous, application, placement, group pgtype.UUID
	var generation, fence, candidates int64
	var digest []byte
	err := tx.QueryRow(ctx, `
SELECT current.id,prior.agent_id,resource.application,resource.placement,f.resource_generation::bigint,
    f.fence_token::bigint,f.work_digest::bytea,prior.role::text,prior.canonical_input,resource.route_group,resource.host,count(*) OVER ()
FROM operations o
JOIN organizations org ON (org.id,org.installation_id)=(o.org_id,$2)
JOIN installations inst ON inst.id=org.installation_id
JOIN resource_fences f ON (f.org_id,f.target_id,f.resource_id)=(o.org_id,$6,$7)
JOIN step_signing_intents prior ON (prior.org_id,prior.operation_id,prior.target_id,prior.resource_id,prior.resource_generation,prior.resource_fence,prior.work_digest)
    =(o.org_id,o.id,f.target_id,f.resource_id,f.resource_generation,f.fence_token,f.work_digest)
JOIN signed_envelopes signed ON (signed.org_id,signed.operation_id,signed.step_no,signed.sequence_no)
    =(prior.org_id,prior.operation_id,prior.step_no,prior.sequence_no)
JOIN agents former ON (former.org_id,former.id)=(prior.org_id,prior.agent_id)
JOIN agents current ON (current.org_id,current.target_id,current.trust_generation)=(f.org_id,f.target_id,inst.trust_generation)
JOIN targets target ON (target.org_id,target.id)=(f.org_id,f.target_id)
JOIN LATERAL (
    SELECT placement.application_id AS application,placement.id AS placement,NULL::uuid AS route_group,'' AS host
    FROM placements placement
    JOIN placement_group_targets member ON (member.org_id,member.group_id,member.target_id)=(placement.org_id,placement.group_id,target.id)
    JOIN cluster_bindings binding ON (binding.org_id,binding.project_id,binding.environment_id,binding.cluster_id)
        =(placement.org_id,placement.project_id,placement.environment_id,target.cluster_id)
    WHERE (placement.org_id,placement.project_id,placement.environment_id,placement.application_id,placement.service_id)
        =(o.org_id,o.project_id,o.environment_id,o.subject_id,f.resource_id)
      AND prior.role='cluster-connector' AND prior.authorized_action='EnsureRevision'
      AND target.runtime='kubernetes' AND current.approved_roles=ARRAY['cluster-connector']::agent_role[]
    UNION ALL
    SELECT r.application_id,NULL::uuid,r.selected_group_id,r.host::text
    FROM routes r
    JOIN placement_groups g ON (g.org_id,g.id)=(r.org_id,r.selected_group_id)
    WHERE (r.org_id,r.project_id,r.environment_id,r.id,r.route_generation)
        =(o.org_id,o.project_id,o.environment_id,f.resource_id,f.resource_generation)
      AND g.runtime='docker' AND target.runtime='docker' AND r.pending_operation_id IS NULL
      AND r.exposure_mode IN ('edge','tunnel') AND prior.role='edge' AND prior.authorized_action='ApplyRoute'
      AND current.approved_roles=ARRAY['edge']::agent_role[]
      AND EXISTS (SELECT `+dockerGroupEdgeTargets+` AND edge_target.id=target.id)
) resource ON true
WHERE (o.org_id,o.project_id,o.environment_id,o.id)=($1,$3,$4,$5)
  AND o.phase='Held' AND o.reason IN ('result-unknown','cp-history-regressed')
  AND current.approved_at IS NOT NULL AND current.revoked_at IS NULL
  AND NOT (inst.issuance_locked OR inst.restore_locked OR inst.upgrade_failed_locked)
  AND prior.expires_at <= statement_timestamp()
  AND (former.revoked_at IS NOT NULL OR former.enrollment_generation<>prior.enrollment_generation OR inst.trust_generation<>prior.trust_generation)
  AND NOT EXISTS (
    SELECT FROM step_signing_intents open
    WHERE (open.org_id,open.target_id,open.resource_id)=(f.org_id,f.target_id,f.resource_id)
      AND open.expires_at>statement_timestamp()
  )`, postgresID(key.OrganizationID), postgresID(key.InstallationID), postgresID(key.ProjectID), postgresID(key.EnvironmentID),
		postgresID(request.Operation), postgresID(request.Target), postgresID(request.Resource)).
		Scan(&active, &previous, &application, &placement, &generation, &fence, &digest, &result.Role, &result.PreviousInput, &group, &result.RouteHostname, &candidates)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, errcode.RUN002
	}
	if err != nil {
		return result, databaseError("could not locate the held transition", err)
	}
	if candidates != 1 {
		return result, errcode.RUN002
	}
	e := &result.Evidence
	e.Agent, e.PreviousAgent, e.Application, e.Placement = active.Bytes, previous.Bytes, application.Bytes, placement.Bytes
	e.Generation, e.Fence, e.PreviousWork = unsignedCounter(generation), unsignedCounter(fence), work.Digest(digest)
	agent := &AgentTx{tx: tx, scope: AgentScope{Installation: key.InstallationID, Org: key.OrganizationID, Agent: e.Agent}}
	result.Node, err = agent.Identity(ctx)
	if errors.Is(err, ErrNotFound) {
		return result, errcode.RUN002
	}
	if err != nil {
		return result, err
	}
	e.Trust, e.Enrollment = result.Node.Trust, result.Node.Enrollment
	e.Session, e.Journal, result.Floor, result.LeaseUntil, err = transitionObservationFloor(ctx, tx, key.OrganizationID,
		e.Agent, request.Resource, e.Trust, e.Enrollment)
	if err != nil {
		return result, err
	}
	step := SigningStepTx{tx: tx, key: ports.StepKey{OrganizationID: key.OrganizationID}}
	result.RouteGroup = group.Bytes
	if result.Role == "edge" {
		result.CheckBackend = func(backend work.ApprovedEndpoint) (RouteBackendReview, error) {
			return readTransitionBackend(ctx, tx, request, group.Bytes, backend)
		}
	}
	result.Reports, err = step.ConnectorObservations(ctx, KubernetesStepEvidence{ManagedStepEvidence: ManagedStepEvidence{
		Agent: e.Agent, Target: request.Target, Service: request.Resource,
	}}, 4)
	return result, err
}

func transitionObservationFloor(ctx context.Context, tx pgx.Tx, organization, agent, resource work.ID,
	trust, enrollment uint64) (work.ID, uint64, uint64, time.Time, error) {
	var session pgtype.UUID
	var journal, floor int64
	var lease time.Time
	err := tx.QueryRow(ctx, `
SELECT cp.active_session_id,cp.counter::bigint,wm.observation_sequence,cp.observation_lease_until
FROM agent_progress_checkpoints cp
JOIN agent_observation_watermarks wm ON (wm.org_id,wm.agent_id,wm.session_id,wm.heartbeat_sequence) =
    (cp.org_id,cp.agent_id,cp.active_session_id,cp.observation_heartbeat_sequence)
WHERE (cp.org_id,cp.agent_id,cp.trust_generation,cp.enrollment_generation,wm.resource_id)=($1,$2,$3,$4,$5)
  AND cp.observation_lease_until>statement_timestamp()`, postgresID(organization), postgresID(agent),
		signedStepGeneration(trust), signedStepGeneration(enrollment), postgresID(resource)).
		Scan(&session, &journal, &floor, &lease)
	if errors.Is(err, pgx.ErrNoRows) {
		return work.ID{}, 0, 0, time.Time{}, errcode.RUN002
	}
	return session.Bytes, unsignedCounter(journal), unsignedCounter(floor), lease,
		databaseError("could not read the current transition observation floor", err)
}

type RouteBackendReview struct {
	Agent, Session, Operation, Service work.ID
	Step                               work.StepNumber
	Floor, Journal, Generation         uint64
	Work                               work.Digest
	Node                               AgentIdentityRow
	Reports                            []ReadinessReport
}

func readTransitionBackend(ctx context.Context, tx pgx.Tx, request ports.TransitionAdoptionRequest, group work.ID,
	backend work.ApprovedEndpoint) (RouteBackendReview, error) {
	bind := backend.Binding
	scope := request.Scope
	var source RouteBackendReview
	var agent, session, operation, service pgtype.UUID
	var step int32
	var sequence, counter, generation int64
	var digest []byte
	err := tx.QueryRow(ctx, `
SELECT agent.id,cp.active_session_id,i.operation_id,i.step_no,r.service_id,wm.observation_sequence,
    cp.counter::bigint,i.resource_generation::bigint,i.work_digest::bytea
FROM routes r
JOIN placements p ON (p.org_id,p.project_id,p.environment_id,p.application_id,p.service_id,p.group_id,p.id)
    =(r.org_id,r.project_id,r.environment_id,r.application_id,r.service_id,$5,$6)
JOIN assignments slot ON (slot.org_id,slot.placement_id,slot.target_id,slot.server_id)=(p.org_id,p.id,$7,$8)
JOIN servers host ON (host.org_id,host.id)=(slot.org_id,slot.server_id)
JOIN agents agent ON (agent.org_id,agent.target_id)=(slot.org_id,slot.target_id)
JOIN resource_fences f ON (f.org_id,f.target_id,f.resource_id)=(r.org_id,agent.target_id,r.service_id)
JOIN step_signing_intents i ON (i.org_id,i.target_id,i.agent_id,i.resource_id,i.resource_fence,i.work_digest)
    =(f.org_id,f.target_id,agent.id,f.resource_id,f.fence_token,f.work_digest)
JOIN signed_envelopes signed ON (signed.org_id,signed.operation_id,signed.step_no,signed.sequence_no)
    =(i.org_id,i.operation_id,i.step_no,i.sequence_no)
JOIN operations approved ON (approved.org_id,approved.id,approved.project_id,approved.environment_id,approved.subject_id)
    =(i.org_id,i.operation_id,r.project_id,r.environment_id,r.application_id)
JOIN agent_progress_checkpoints cp ON (cp.org_id,cp.agent_id,cp.trust_generation,cp.enrollment_generation)
    =(i.org_id,i.agent_id,i.trust_generation,i.enrollment_generation)
JOIN agent_observation_watermarks wm ON (wm.org_id,wm.agent_id,wm.session_id,wm.heartbeat_sequence,wm.resource_id)
    =(cp.org_id,cp.agent_id,cp.active_session_id,cp.observation_heartbeat_sequence,r.service_id)
WHERE (r.org_id,r.project_id,r.environment_id,r.id,r.selected_group_id)=($1,$2,$3,$4,$5)
  AND host.private_address=$9::inet AND host.decommissioned_at IS NULL AND slot.retired_at IS NULL
  AND i.role='workload' AND i.authorized_action='EnsureRevision'
  AND agent.approved_roles=ARRAY['workload']::agent_role[] AND agent.revoked_at IS NULL
  AND cp.observation_lease_until>statement_timestamp()`, postgresID(scope.OrganizationID), postgresID(scope.ProjectID),
		postgresID(scope.EnvironmentID), postgresID(request.Resource), postgresID(group), postgresID(bind.Placement),
		postgresID(bind.Target), postgresID(bind.ID), backend.Host).
		Scan(&agent, &session, &operation, &step, &service, &sequence, &counter, &generation, &digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return source, errcode.RUN002
	}
	if err != nil {
		return source, databaseError("could not locate the route workload", err)
	}
	source.Agent, source.Session, source.Operation, source.Service = agent.Bytes, session.Bytes, operation.Bytes, service.Bytes
	source.Step, source.Floor, source.Journal = work.StepNumber(unsignedStepNumber(step)), unsignedCounter(sequence), unsignedCounter(counter)
	source.Generation, source.Work = unsignedCounter(generation), work.Digest(digest)
	current := &AgentTx{tx: tx, scope: AgentScope{Installation: scope.InstallationID, Org: scope.OrganizationID, Agent: source.Agent}}
	source.Node, err = current.Identity(ctx)
	if err != nil {
		return source, err
	}
	source.Reports, err = readReadinessReports(ctx, tx, postgresID(scope.OrganizationID), operation, postgresID(bind.Target), step)
	return source, err
}

func lockTransitionResource(ctx context.Context, tx pgx.Tx, organization, target, resource work.ID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('codename/transition/' || $1::text,0))`,
		organization.String()+"/"+target.String()+"/"+resource.String())
	return databaseError("could not lock the transition resource", err)
}
