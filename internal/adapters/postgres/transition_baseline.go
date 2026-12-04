package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type TransitionBaseline struct {
	Evidence      ports.TransitionAdoptionEvidence
	PreviousInput []byte
}

func (tx *SigningStepTx) ConnectorBaseline(ctx context.Context, step KubernetesStepEvidence) (TransitionBaseline, error) {
	var result TransitionBaseline
	var evidence, digest, plan, apply []byte
	err := tx.tx.QueryRow(ctx, `
SELECT adopted.evidence,adopted.evidence_digest::bytea,adopted.plan_digest::bytea,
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
  AND prior.expires_at<=adopted.adopted_at AND prior.authorized_action='EnsureRevision' AND prior.role='cluster-connector'
ORDER BY adopted.previous_fence DESC LIMIT 1`,
		postgresID(tx.key.OrganizationID), postgresID(step.Target), postgresID(step.Service), postgresID(step.Project), postgresID(step.Environment),
		signedStepGeneration(uint64(tx.key.TrustGeneration)), signedStepGeneration(step.Fence)).
		Scan(&evidence, &digest, &plan, &apply, &result.PreviousInput)
	if err != nil {
		return result, rowError("could not read the adopted connector baseline", err)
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
	return result, nil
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
		err := state.Start(plan)
		if !errors.Is(err, errcode.RES002) || state.Run == nil || state.Run.Current == nil ||
			state.Run.Plan.OperationID == plan.OperationID || (state.Run.Status != releases.EffectUnknown && state.Run.Status != releases.Pending) ||
			state.Run.Current.Token.Target.Kind != work.RuntimeKubernetes {
			return err
		}
		if err := db.useAdoptedConnector(ctx, scope.Ref(), application, state); err != nil {
			return err
		}
		return state.Start(plan)
	})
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
