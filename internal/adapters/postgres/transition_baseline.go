package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type TransitionBaseline struct {
	adoption      work.ID
	Evidence      ports.TransitionAdoptionEvidence
	PreviousInput []byte
}

func (tx *SigningStepTx) ConnectorBaseline(ctx context.Context, step KubernetesStepEvidence) (TransitionBaseline, error) {
	return tx.transitionBaseline(ctx, step.ManagedStepEvidence, step.Target, step.Service, "EnsureRevision", "cluster-connector")
}

func (tx *SigningStepTx) RouteBaseline(ctx context.Context, step ManagedStepEvidence) (TransitionBaseline, error) {
	return tx.transitionBaseline(ctx, step, step.Shift.Target, step.Shift.ID, "ApplyRoute", "edge")
}

func (tx *SigningStepTx) transitionBaseline(ctx context.Context, step ManagedStepEvidence,
	target, resource work.ID, action, role string) (TransitionBaseline, error) {
	var result TransitionBaseline
	var evidence, digest, plan, apply []byte
	var adoption pgtype.UUID
	err := tx.tx.QueryRow(ctx, `
SELECT adopted.adoption_operation_id,adopted.evidence,adopted.evidence_digest::bytea,adopted.plan_digest::bytea,
       m.action_intent_digest::bytea,prior.canonical_input
FROM transition_adoptions adopted
JOIN operations o ON (o.org_id,o.id,o.plan_id,o.plan_digest) =
    (adopted.org_id,adopted.adoption_operation_id,adopted.plan_id,adopted.plan_digest)
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest,p.diff_digest) =
    (adopted.org_id,adopted.plan_id,adopted.plan_digest,adopted.evidence_digest)
JOIN operation_authorizations a ON (a.org_id,a.operation_id,a.principal_session_id) =
    (adopted.org_id,adopted.adoption_operation_id,adopted.approver_session_id)
JOIN mfa_consumptions m ON (m.challenge_id,m.session_id) =
    (adopted.mfa_challenge_id,adopted.approver_session_id)
JOIN step_signing_intents prior ON (prior.org_id,prior.operation_id,prior.target_id,prior.resource_id,prior.resource_fence) =
    (adopted.org_id,adopted.previous_operation_id,adopted.target_id,adopted.resource_id,adopted.previous_fence)
JOIN signed_envelopes signed ON (signed.org_id,signed.operation_id,signed.step_no,signed.sequence_no) =
    (prior.org_id,prior.operation_id,prior.step_no,prior.sequence_no)
WHERE (adopted.org_id,adopted.target_id,adopted.resource_id,o.project_id,o.environment_id,o.trust_generation)=($1,$2,$3,$4,$5,$6)
  AND adopted.previous_fence<$7 AND o.phase='Succeeded' AND o.subject_id=adopted.previous_operation_id
  AND o.action='planAdoptOperationTransition' AND p.action=o.action AND p.phase='Applied' AND p.actor_kind='human'
  AND a.principal_token_id IS NULL AND a.principal_user_id=o.actor_id AND p.actor_id=o.actor_id
  AND m.action='applyChangePlan' AND m.consumed_at<=adopted.adopted_at
  AND prior.expires_at<=adopted.adopted_at AND prior.authorized_action=$8 AND prior.role=$9::agent_role
ORDER BY adopted.previous_fence DESC LIMIT 1`,
		postgresID(tx.key.OrganizationID), postgresID(target), postgresID(resource), postgresID(step.Project), postgresID(step.Environment),
		signedStepGeneration(uint64(tx.key.TrustGeneration)), signedStepGeneration(step.Fence), action, role).
		Scan(&adoption, &evidence, &digest, &plan, &apply, &result.PreviousInput)
	if err != nil {
		return result, rowError("could not read the adopted transition baseline", err)
	}
	if json.Unmarshal(evidence, &result.Evidence) != nil {
		return result, errcode.RUN002
	}
	bound, err := json.Marshal(result.Evidence)
	if err != nil || sha256.Sum256(bound) != digestValue(digest) {
		return result, errcode.RUN002
	}
	proof, err := plans.ApplyIntent(model.ChangePlan{Digest: digestValue(plan)}, plans.Metadata{}, work.ID{})
	if err != nil || digestValue(apply) != proof.Digest {
		return result, errcode.RUN002
	}
	result.adoption = adoption.Bytes
	return result, nil
}

// UseTransitionBaseline couples a verified baseline to the signature this
// transaction is about to persist. A replay leaves the existing use intact.
func (tx *SigningStepTx) UseTransitionBaseline(baseline TransitionBaseline) error {
	if baseline.adoption == (work.ID{}) || tx.adoption != (work.ID{}) && tx.adoption != baseline.adoption {
		return errcode.RUN002
	}
	tx.adoption = baseline.adoption
	return nil
}

func (tx *SigningStepTx) recordTransitionUse(ctx context.Context, sequence uint64) error {
	if tx.adoption == (work.ID{}) {
		return nil
	}
	result, err := tx.tx.Exec(ctx, `
INSERT INTO transition_adoption_uses (org_id,adoption_operation_id,operation_id,step_no,sequence_no,signed_at)
SELECT a.org_id,a.adoption_operation_id,s.operation_id,s.step_no,s.sequence_no,s.signed_at
FROM signed_envelopes s
JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
JOIN transition_adoptions a ON (a.org_id,a.target_id,a.resource_id)=(i.org_id,i.target_id,i.resource_id)
WHERE (s.org_id,s.operation_id,s.step_no,s.sequence_no)=($1,$2,$3,$4)
  AND a.adoption_operation_id=$5 AND a.previous_fence<i.resource_fence
ON CONFLICT DO NOTHING`, postgresID(tx.key.OrganizationID), postgresID(work.ID(tx.key.OperationID)),
		signedStepNumber(uint32(tx.key.Step)), signedStepGeneration(sequence), postgresID(tx.adoption))
	if err != nil {
		return databaseError("could not record the signed transition adoption use", err)
	}
	if result.RowsAffected() != 1 {
		return errcode.RUN002
	}
	return nil
}

func readAdoptedConnector(ctx context.Context, tx pgx.Tx, scope model.ScopeRef, operation, target, resource work.ID) (ports.TransitionAdoptionEvidence, error) {
	var evidence ports.TransitionAdoptionEvidence
	var raw []byte
	err := tx.QueryRow(ctx, `
SELECT adopted.evidence
FROM transition_adoptions adopted
JOIN operations accepted ON (accepted.org_id,accepted.id)=(adopted.org_id,adopted.adoption_operation_id)
WHERE (adopted.org_id,adopted.previous_operation_id,adopted.target_id,adopted.resource_id)=($1,$2,$3,$4)
  AND (accepted.project_id,accepted.environment_id)=($5,$6)
  AND accepted.phase='Succeeded' AND accepted.action='planAdoptOperationTransition'`,
		postgresID(scope.OrganizationID), postgresID(operation), postgresID(target), postgresID(resource),
		postgresID(scope.ProjectID), postgresID(scope.EnvironmentID)).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return evidence, ErrNotFound
	}
	if err != nil {
		return evidence, databaseError("could not read the planned connector baseline", err)
	}
	err = json.Unmarshal(raw, &evidence)
	return evidence, err
}

func (store *Store) StartAdoptableRollout(ctx context.Context, scope model.TenantScope, application work.ID, plan releases.Plan) error {
	return store.updateRollout(ctx, scope, application, func(db *tenantTx, state *releases.State) error {
		if state.Run == nil || state.Run.Plan.OperationID != plan.OperationID {
			if err := db.requireRunnableRollout(ctx, plan.OperationID); err != nil {
				return err
			}
			if err := db.closeUnstartedCancellation(ctx, state); err != nil {
				return err
			}
		}
		err := state.Start(plan)
		if !errors.Is(err, errcode.RES002) || state.Run == nil || state.Run.Current == nil ||
			state.Run.Plan.OperationID == plan.OperationID || (state.Run.Status != releases.EffectUnknown && state.Run.Status != releases.Pending) {
			return err
		}
		previous := state.Run.Plan.OperationID
		switch state.Run.Current.Token.Target.Kind {
		case work.RuntimeKubernetes:
			err = db.useAdoptedConnector(ctx, scope.Ref(), application, state)
		case work.RuntimeDocker:
			err = db.useAdoptedDockerRoute(ctx, scope.Ref(), application, state)
		case work.RuntimeSwarm:
			return err
		default:
			return err
		}
		if err != nil {
			return err
		}
		if err := state.Start(plan); err != nil {
			return err
		}
		return db.finishAdoptedRollout(ctx, application, previous, plan.OperationID)
	})
}

// requireRunnableRollout checks the operation again under the application
// lock before its rollout starts. The worker reads the operation and its
// approval in earlier transactions; a cancellation settled in between finds
// no rollout of this operation to close, so starting it then would leave a
// Pending run of a finished operation that refuses every later release of
// the application with E-RES-002. Cancellation settlement takes the same
// application lock first, so it either closes the started run or is seen here.
func (db *tenantTx) requireRunnableRollout(ctx context.Context, operation work.ID) error {
	var stopped, held bool
	err := db.raw.QueryRow(ctx, `
SELECT cancel_requested_at IS NOT NULL OR finished_at IS NOT NULL OR phase='Cancelling', phase='Held'
FROM operations WHERE (org_id,id)=($1,$2)`, db.org(), postgresID(operation)).Scan(&stopped, &held)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// No accepted release to start: writing the rollout refuses it.
		return nil
	case err != nil:
		return databaseError("could not check the rollout operation", err)
	case stopped:
		return errcode.WORK003
	case held:
		return errcode.WORK002
	}
	return nil
}

// closeUnstartedCancellation closes the rollout of an operation whose
// cancellation the database settled at once because none of its steps had
// started (settle_unstarted_cancellation). The worker may already have
// started that rollout, for a node that is not connected, and the settlement
// that closes a rollout (settleCancellation) never runs for it, so its run
// stayed Pending and refused every later release of the application with
// E-RES-002 (E2E-15). No step, command run or target progress of the
// operation exists, so nothing of it reached a node.
func (db *tenantTx) closeUnstartedCancellation(ctx context.Context, state *releases.State) error {
	run := state.Run
	if run == nil || run.Status != releases.Pending && run.Status != releases.EffectUnknown {
		return nil
	}
	var unstarted bool
	err := db.raw.QueryRow(ctx, `
SELECT o.phase='Cancelled' AND o.finished_at IS NOT NULL
  AND NOT EXISTS (SELECT FROM operation_steps s WHERE (s.org_id,s.operation_id)=(o.org_id,o.id) AND s.attempt > 0)
  AND NOT EXISTS (SELECT FROM release_command_runs c WHERE (c.org_id,c.operation_id)=(o.org_id,o.id))
  AND NOT EXISTS (SELECT FROM release_target_states t WHERE t.org_id=o.org_id AND t.release_id=o.release_id)
FROM operations o WHERE (o.org_id,o.id)=($1,$2)`, db.org(), postgresID(run.Plan.OperationID)).Scan(&unstarted)
	switch {
	case errors.Is(err, pgx.ErrNoRows) || err == nil && !unstarted:
		return nil
	case err != nil:
		return databaseError("could not check the previous rollout's cancellation", err)
	}
	return state.StopSettled(run.Plan.OperationID, false)
}

func (db *tenantTx) finishAdoptedRollout(ctx context.Context, application, previous, successor work.ID) error {
	ref := db.session.scope.Ref()
	// Keep the historical evidence and close only the incident whose complete
	// adoption this successor has just taken over.
	result, err := db.raw.Exec(ctx, `
WITH incident AS (
  SELECT o.org_id,o.id,coverage.ids,
    CASE WHEN EXISTS (
      SELECT FROM operation_steps earlier
      WHERE (earlier.org_id,earlier.operation_id)=(o.org_id,o.id)
        AND earlier.completed_at IS NOT NULL
        AND earlier.step_no < (SELECT min(s.step_no) FROM operation_steps s
          WHERE (s.org_id,s.operation_id)=(o.org_id,o.id) AND s.completed_at IS NULL)
    ) THEN 'PartiallyApplied' ELSE 'Cancelled' END AS phase
  FROM operations o CROSS JOIN LATERAL (`+adoptionCoverage+`) coverage
  WHERE (o.org_id,o.project_id,o.environment_id,o.subject_id,o.id)=($1,$2,$3,$4,$5)
    AND `+adoptableApplicationHold+` AND coverage.complete
  FOR UPDATE OF o
), finished AS (
  UPDATE operations o SET phase=incident.phase::operation_phase,reason=NULL,finished_at=clock_timestamp()
  FROM incident WHERE (o.org_id,o.id)=(incident.org_id,incident.id)
  RETURNING o.org_id,o.id,incident.phase,incident.ids
)
INSERT INTO audit_events (org_id,public_id,subject_actor,operation_id,request_id,action,result,safe_fields)
SELECT org_id,gen_random_uuid(),$7,id,$6,'operation.adoption-takeover','completed',
  jsonb_build_object('parent',id,'successor',$6::uuid,'adoptions',ids,'previousReason','result-unknown','phase',phase)
FROM finished`, db.org(), postgresID(ref.ProjectID), postgresID(ref.EnvironmentID), postgresID(application),
		postgresID(previous), postgresID(successor), postgresID(work.ID(db.session.PrincipalID())))
	if err != nil {
		return databaseError("could not settle adopted rollout", err)
	}
	if result.RowsAffected() != 1 {
		return errcode.RES002
	}
	return nil
}

func (db *tenantTx) useAdoptedConnector(ctx context.Context, scope model.ScopeRef, application work.ID, state *releases.State) error {
	run := state.Run
	current := run.Current
	target := current.Token.Target.TargetID
	var service pgtype.UUID
	err := db.raw.QueryRow(ctx, `
SELECT service_id FROM placements WHERE (org_id,project_id,environment_id,application_id,id)=($1,$2,$3,$4,$5)`,
		db.org(), postgresID(scope.ProjectID), postgresID(scope.EnvironmentID), postgresID(application),
		postgresID(current.PlacementID)).Scan(&service)
	if err != nil {
		return rowError("could not locate the adopted connector placement", err)
	}
	adopted, err := readAdoptedConnector(ctx, db.raw, scope, run.Plan.OperationID, target, service.Bytes)
	if errors.Is(err, ErrNotFound) {
		return errcode.RES002
	}
	if err != nil {
		return err
	}
	if adopted.Application != application || adopted.Placement != current.PlacementID {
		return errcode.RES002
	}
	revision, err := loadPlacedRevision(ctx, db.raw, scope.OrganizationID, adopted.Placement, service.Bytes, adopted.Revision)
	if err != nil {
		return rowError("could not read the adopted workload revision", err)
	}
	return state.AdoptConnector(adopted.Operation, adopted.Placement, adopted.Target, adopted.Agent,
		releases.Revision{ID: revision.ID, Digest: revision.ImageDigest})
}

func (tx *SigningStepTx) ConnectorBaselineReview(ctx context.Context, step KubernetesStepEvidence,
	baseline TransitionBaseline) (TransitionReview, error) {
	e := baseline.Evidence
	if err := lockAgentReceipts(ctx, tx.tx, tx.key.OrganizationID, step.Agent); err != nil {
		return TransitionReview{}, err
	}
	node, err := tx.Agent(step.Agent).Identity(ctx)
	if err != nil {
		return TransitionReview{}, err
	}
	session, journal, floor, lease, err := transitionObservationFloor(ctx, tx.tx,
		tx.key.OrganizationID, step.Agent, step.Service, node.Trust, node.Enrollment)
	if err != nil || session != e.Session || node.Trust != e.Trust || node.Enrollment != e.Enrollment {
		return TransitionReview{}, errcode.RUN002
	}
	e.Sequence, e.Journal = 0, journal
	reports, err := tx.ConnectorObservations(ctx, step, 4)
	return TransitionReview{Evidence: e, Role: "cluster-connector", Floor: max(floor, baseline.Evidence.Sequence),
		Node: node, LeaseUntil: lease, PreviousInput: baseline.PreviousInput, Reports: reports}, err
}

// AdoptedRouteDigest gives the worker a proposed comparison value. Only the signer
// can independently validate the recorded approval and current runtime evidence.
func (store *Store) AdoptedRouteDigest(ctx context.Context, key ports.StepKey, shift DockerRouteShift) (work.Digest, error) {
	var digest work.Digest
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var err error
		digest, err = adoptedRouteDigest(ctx, tx, key.OrganizationID, shift)
		return err
	})
	return digest, err
}

func adoptedRouteDigest(ctx context.Context, tx pgx.Tx, org work.ID, shift DockerRouteShift) (work.Digest, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `
WITH previous AS (
	SELECT i.operation_id,i.resource_fence
	FROM step_signing_intents i JOIN signed_envelopes signed USING (org_id,operation_id,step_no,sequence_no)
	WHERE (i.org_id,i.resource_id)=($1,$2) AND i.resource_generation<$3
	  AND i.role='edge' AND i.authorized_action='ApplyRoute'
	ORDER BY i.resource_generation DESC,i.resource_fence DESC LIMIT 1
)
SELECT a.evidence
FROM previous i
JOIN transition_adoptions a ON (a.org_id,a.previous_operation_id,a.resource_id,a.previous_fence)=($1,i.operation_id,$2,i.resource_fence)
WHERE a.target_id=$4`, postgresID(org), postgresID(shift.ID),
		signedStepGeneration(shift.Generation), postgresID(shift.Target)).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return work.Digest{}, nil
	}
	if err != nil {
		return work.Digest{}, databaseError("could not read the proposed route baseline", err)
	}
	var evidence ports.TransitionAdoptionEvidence
	if json.Unmarshal(raw, &evidence) != nil || evidence.RouteDigest == (work.Digest{}) {
		return work.Digest{}, errcode.RUN002
	}
	return evidence.RouteDigest, nil
}

func (tx *SigningStepTx) RouteBaselineReview(ctx context.Context, step ManagedStepEvidence, baseline TransitionBaseline) (TransitionReview, error) {
	e := baseline.Evidence
	if err := lockAgentReceipts(ctx, tx.tx, tx.key.OrganizationID, step.Shift.Agent); err != nil {
		return TransitionReview{}, err
	}
	if err := lockRouteWorkloadReports(ctx, tx.tx, e); err != nil {
		return TransitionReview{}, err
	}
	bound, err := tx.EdgeRouteBinding(ctx, step.Shift)
	if err != nil || !bound {
		return TransitionReview{}, errcode.RUN002
	}
	node, err := tx.Agent(step.Shift.Agent).Identity(ctx)
	if err != nil {
		return TransitionReview{}, err
	}
	session, journal, floor, lease, err := transitionObservationFloor(ctx, tx.tx,
		tx.key.OrganizationID, step.Shift.Agent, step.Shift.ID, node.Trust, node.Enrollment)
	if err != nil || session != e.Session || node.Trust != e.Trust || node.Enrollment != e.Enrollment {
		return TransitionReview{}, errcode.RUN002
	}
	e.Sequence, e.Journal = 0, journal
	reports, err := tx.ConnectorObservations(ctx, KubernetesStepEvidence{ManagedStepEvidence: ManagedStepEvidence{
		Agent: step.Shift.Agent, Target: step.Shift.Target, Service: step.Shift.ID,
	}}, 4)
	if err != nil {
		return TransitionReview{}, err
	}
	preceding, generation, err := precedingRoute(ctx, tx.tx, e)
	return TransitionReview{Evidence: e, Role: "edge", PrecedingRoute: preceding, PrecedingRouteGeneration: generation, Floor: max(floor, baseline.Evidence.Sequence), Node: node, LeaseUntil: lease,
		PreviousInput: baseline.PreviousInput, Reports: reports, RouteGroup: step.Shift.Group, RouteHostname: step.Shift.Host,
		CheckBackend: func(backend work.ApprovedEndpoint) (RouteBackendReview, error) {
			return readTransitionBackend(ctx, tx.tx, e.TransitionAdoptionRequest, step.Shift.Group, backend)
		},
	}, err
}

func (db *tenantTx) useAdoptedDockerRoute(ctx context.Context, scope model.ScopeRef, application work.ID, state *releases.State) error {
	run := state.Run
	current := run.Current
	if current.Token.Phase != releases.Shift {
		return errcode.RES002
	}
	rows, err := db.raw.Query(ctx, `
SELECT service.id,adopted.evidence
FROM approved_docker_route_shifts approved
JOIN routes r ON (r.org_id,r.id,r.application_id)=(approved.org_id,approved.route_id,$3)
JOIN services service ON (service.org_id,service.id)=(r.org_id,r.service_id)
JOIN step_signing_intents i ON
    (i.org_id,i.operation_id,i.resource_id,i.resource_generation)=(approved.org_id,approved.operation_id,r.id,approved.route_generation)
JOIN signed_envelopes signed ON (signed.org_id,signed.operation_id,signed.step_no,signed.sequence_no)
    =(i.org_id,i.operation_id,i.step_no,i.sequence_no)
LEFT JOIN transition_adoptions adopted ON (adopted.org_id,adopted.previous_operation_id,adopted.target_id,adopted.resource_id,adopted.previous_fence)
    =(i.org_id,i.operation_id,i.target_id,i.resource_id,i.resource_fence)
WHERE (approved.org_id,approved.operation_id,approved.placement_id) = ($1,$2,$4)
  AND (r.project_id,r.environment_id)=($5,$6)
  AND i.role='edge' AND i.authorized_action='ApplyRoute'`, db.org(), postgresID(run.Plan.OperationID), postgresID(application),
		postgresID(current.PlacementID), postgresID(scope.ProjectID), postgresID(scope.EnvironmentID))
	if err != nil {
		return databaseError("could not read adopted rollout routes", err)
	}
	defer rows.Close()
	var chosen ports.TransitionAdoptionEvidence
	var service work.ID
	for rows.Next() {
		var currentService pgtype.UUID
		var evidence ports.TransitionAdoptionEvidence
		var raw []byte
		if err := rows.Scan(&currentService, &raw); err != nil {
			return databaseError("could not read adopted rollout evidence", err)
		}
		if json.Unmarshal(raw, &evidence) != nil || evidence.Operation != run.Plan.OperationID ||
			evidence.Application != application || evidence.Placement != current.PlacementID || evidence.Revision == (work.ID{}) ||
			evidence.RouteDigest == (work.Digest{}) ||
			(service != (work.ID{}) && (service != currentService.Bytes ||
				chosen.Revision != evidence.Revision || chosen.RestartOrdinal != evidence.RestartOrdinal)) {
			return errcode.RES002
		}
		service, chosen = currentService.Bytes, evidence
	}
	if err := rows.Err(); err != nil {
		return databaseError("could not finish adopted rollout routes", err)
	}
	if service == (work.ID{}) {
		return errcode.RES002
	}
	revision, err := loadPlacedRevision(ctx, db.raw, scope.OrganizationID, chosen.Placement, service, chosen.Revision)
	if err != nil {
		return rowError("could not read the adopted Docker revision", err)
	}
	return state.AdoptDockerRoute(chosen.Operation, chosen.Placement, current.Token.Target.TargetID,
		releases.Revision{ID: revision.ID, Digest: revision.ImageDigest}, chosen.RestartOrdinal)
}
