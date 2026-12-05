package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/domain/plans"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type TransitionAdoptions struct {
	Review  ports.TransitionAdoptionReviewer
	Confirm ports.TransitionAdoptionConfirmer
}

type transitionAdoptionInput struct {
	BaseGeneration work.Generation `json:"baseGeneration"`
	Resource       work.ID         `json:"resourceRef"`
	Target         work.ID         `json:"targetRef"`
	Reason         string          `json:"reason"`
}

type transitionAdoptionPlan struct {
	Evidence ports.TransitionAdoptionEvidence
	Digest   work.Digest
	Reason   string
}

func (a TransitionAdoptions) Evaluate(ctx context.Context, tx ports.TenantTx, resource ports.ScopedResource, raw json.RawMessage) (PlanEvaluation, error) {
	db, err := deployTx(tx, resource.Scope)
	if err != nil {
		return PlanEvaluation{}, err
	}
	if db.session.scope.Subject().Kind() != model.SubjectHuman {
		return PlanEvaluation{}, errcode.AUTH002
	}
	var input transitionAdoptionInput
	if jsonv2.Unmarshal(raw, &input, jsonv2.RejectUnknownMembers(true)) != nil || input.Resource == (work.ID{}) ||
		input.Target == (work.ID{}) || strings.TrimSpace(input.Reason) == "" || utf8.RuneCountInString(input.Reason) > 512 ||
		strings.ContainsRune(input.Reason, '\x00') {
		return PlanEvaluation{}, errcode.REQ006
	}
	op, err := db.Get(ctx, model.OperationID(resource.Resource.ID))
	if err != nil {
		return PlanEvaluation{}, err
	}
	if op.ID != model.OperationID(resource.Resource.ID) {
		return PlanEvaluation{}, errcode.RES001
	}
	if input.BaseGeneration != op.Generation {
		return PlanEvaluation{}, errcode.PLAN003
	}
	if op.Status.Phase != model.OperationHeld ||
		(op.Status.Reason != model.ReasonResultUnknown && op.Status.Reason != model.ReasonCPHistoryRegressed) {
		return PlanEvaluation{}, errcode.RES002
	}
	if err := db.checkAdoptionResolution(ctx, work.ID(op.ID)); err != nil {
		return PlanEvaluation{}, err
	}
	req := ports.TransitionAdoptionRequest{Scope: resource.Scope, Operation: work.ID(op.ID), Resource: input.Resource, Target: input.Target}
	var adopted bool
	if err := db.raw.QueryRow(ctx, `
SELECT EXISTS (SELECT FROM transition_adoptions
  WHERE (org_id, previous_operation_id, target_id, resource_id)=($1,$2,$3,$4))`,
		db.org(), postgresID(req.Operation), postgresID(req.Target), postgresID(req.Resource)).Scan(&adopted); err != nil {
		return PlanEvaluation{}, databaseError("could not check the transition incident", err)
	}
	if adopted {
		return PlanEvaluation{}, errcode.RES002
	}
	if a.Review == nil {
		return PlanEvaluation{}, errcode.RUN002
	}
	evidence, err := a.Review(ctx, req)
	if err != nil {
		return PlanEvaluation{}, err
	}
	if evidence.TransitionAdoptionRequest != req || evidence.Report == (work.Digest{}) ||
		(evidence.Revision == (work.ID{}) && evidence.RouteDigest == (work.Digest{})) || evidence.Fence == 0 {
		return PlanEvaluation{}, errcode.RUN002
	}
	body, err := json.Marshal(evidence)
	if err != nil {
		return PlanEvaluation{}, err
	}
	db.stagedTransitionAdoption = &transitionAdoptionPlan{Evidence: evidence, Digest: sha256.Sum256(body), Reason: input.Reason}
	resource.Resource.Generation, resource.Resource.Fence = op.Generation, work.ResourceFence(evidence.Fence)
	return PlanEvaluation{Resource: resource, Risk: model.RiskSensitive, RequireFreshMFA: true,
		DiffDigest: db.stagedTransitionAdoption.Digest, Changes: []plans.ChangeUnit{{Target: input.Resource, Transition: model.PlanTransitionAdoption}}}, nil
}

func (a TransitionAdoptions) Apply(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan) error {
	db, err := deployTx(tx, plan.Scope)
	if err != nil {
		return err
	}
	staged, approval := db.stagedTransitionAdoption, db.transitionAdoptionMFA
	if a.Confirm == nil {
		return errcode.RUN002
	}
	if staged == nil || approval.ChallengeID == (ports.ChallengeID{}) || a.Review == nil {
		return errcode.PLAN003
	}
	e := staged.Evidence
	if err := db.queries.ShareTrustLock(ctx, postgresID(plan.Scope.InstallationID)); err != nil {
		return databaseError("could not lock transition adoption trust", err)
	}
	if err := lockNodeRevocation(ctx, db.raw, plan.Scope.OrganizationID, false); err != nil {
		return err
	}
	if err := db.lockAdoptionIncident(ctx, e.Operation); err != nil {
		return err
	}
	if err := lockAgentReceipts(ctx, db.raw, plan.Scope.OrganizationID, e.Agent); err != nil {
		return err
	}
	if err := lockRouteWorkloadReports(ctx, db.raw, e); err != nil {
		return err
	}
	if err := lockTransitionResource(ctx, db.raw, plan.Scope.OrganizationID, e.Target, e.Resource); err != nil {
		return err
	}
	latest, err := a.Review(ctx, e.TransitionAdoptionRequest)
	if errors.Is(err, errcode.RES002) {
		return err
	}
	if err != nil || latest != e {
		return errcode.PLAN003
	}
	body, err := json.Marshal(e)
	if err != nil {
		return err
	}
	result, err := db.raw.Exec(ctx, `
INSERT INTO transition_adoptions (org_id,previous_operation_id,target_id,resource_id,adoption_operation_id,plan_id,plan_digest,previous_fence,
    evidence,evidence_digest,reason,mfa_challenge_id,approver_session_id)
SELECT o.org_id,$3,$4,$5,o.id,o.plan_id,o.plan_digest,$6,$7::jsonb,$8::bytea,$9,$10,$11
FROM operations o
JOIN transition_adoption_verifications v ON (v.org_id,v.plan_id,v.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
JOIN operations held ON (held.org_id,held.id)=(o.org_id,$3)
WHERE o.org_id=$1 AND o.plan_id=$2 AND o.action='planAdoptOperationTransition'
  AND v.evidence_digest=$8::bytea AND v.expires_at>statement_timestamp()
  AND held.phase='Held' AND held.reason IN ('result-unknown','cp-history-regressed')
ON CONFLICT DO NOTHING`, db.org(), postgresID(work.ID(plan.ID)), postgresID(e.Operation), postgresID(e.Target), postgresID(e.Resource),
		signedStepGeneration(e.Fence), body, staged.Digest[:], staged.Reason, postgresID(work.ID(approval.ChallengeID)),
		postgresID(boundHumanSession(ctx).ID))
	if err != nil {
		return databaseError("could not record transition adoption", err)
	}
	if result.RowsAffected() != 1 {
		var closed bool
		err := db.raw.QueryRow(ctx, `
SELECT EXISTS (SELECT FROM transition_adoptions WHERE (org_id,target_id,resource_id,previous_fence)=($1,$2,$3,$4))`,
			db.org(), postgresID(e.Target), postgresID(e.Resource), signedStepGeneration(e.Fence)).Scan(&closed)
		if err != nil {
			return databaseError("could not check conflicting transition adoption", err)
		}
		if closed {
			return errcode.RES002
		}
		return errcode.PLAN003
	}
	return nil
}

func lockRouteWorkloadReports(ctx context.Context, tx pgx.Tx, evidence ports.TransitionAdoptionEvidence) error {
	if evidence.RouteDigest == (work.Digest{}) {
		return nil
	}
	var previous string
	for encoded := range strings.SplitSeq(evidence.RouteWorkloadAgents, ",") {
		agent, err := work.ParseID(encoded)
		if err != nil || agent == (work.ID{}) || agent == evidence.Agent || encoded != agent.String() || encoded <= previous {
			return errcode.RUN002
		}
		if err := lockAgentReceipts(ctx, tx, evidence.Scope.OrganizationID, agent); err != nil {
			return err
		}
		previous = encoded
	}
	return nil
}

func (tx *tenantTx) SetTransitionAdoptionMFA(receipt ports.StepUpReceipt) {
	tx.transitionAdoptionMFA = receipt
}

func (db *tenantTx) lockAdoptionIncident(ctx context.Context, operation work.ID) error {
	var held bool
	err := db.raw.QueryRow(ctx, `
SELECT phase='Held' AND reason IN ('result-unknown','cp-history-regressed')
FROM operations WHERE (org_id,id)=($1,$2) FOR UPDATE`, db.org(), postgresID(operation)).Scan(&held)
	if err != nil {
		return rowError("could not lock the adoption incident", err)
	}
	if !held {
		return errcode.RES002
	}
	return db.checkAdoptionResolution(ctx, operation)
}

func (db *tenantTx) checkAdoptionResolution(ctx context.Context, operation work.ID) error {
	applied, err := db.queries.HasAppliedHeldResolution(ctx, sqlgen.HasAppliedHeldResolutionParams{
		OrgID: db.org(), ParentID: postgresID(operation),
	})
	if err != nil {
		return databaseError("could not check applied resolution before adoption", err)
	}
	if applied {
		return errcode.RES002
	}
	return nil
}
