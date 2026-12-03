package postgres

import (
	"context"
	"encoding/json"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5/pgtype"
)

func lockQuarantineOrganization(ctx context.Context, tx *tenantTx) error {
	// Acquire the lock for the acceptance counter before taking the policy read lock.
	var org pgtype.UUID
	return lookupError(tx.raw.QueryRow(ctx, "SELECT id FROM organizations WHERE id=$1 AND installation_id=$2 FOR NO KEY UPDATE",
		tx.org(), postgresID(tx.session.scope.Ref().InstallationID)).Scan(&org))
}

func recordQuarantineOperation(ctx context.Context, rows *planRows, intent ports.ActionIntent,
	agent, incident work.ID, trust, policyGeneration work.Generation) (work.ID, error) {
	source := id.Random{}
	plan, err := source.New()
	if err != nil {
		return work.ID{}, err
	}
	operation, err := source.New()
	if err != nil {
		return work.ID{}, err
	}
	subject := rows.session.scope.Subject()
	typedInput, err := json.Marshal(map[string]work.ID{"incidentId": incident, "agentId": agent,
		"targetId": intent.Resource.Resource.ID})
	if err != nil {
		return work.ID{}, err
	}
	planDigest := scopedEnrollmentDigest(agent, intent.Digest)
	if err := rows.queries.InsertChangePlan(ctx, sqlgen.InsertChangePlanParams{
		OrgID: rows.org(), ID: postgresID(plan), ActorID: postgresID(work.ID(subject.ID())), ActorKind: "human",
		Action: string(intent.Action), SubjectKind: "Agent", SubjectID: postgresID(agent), InputDigest: intent.Digest[:],
		DiffDigest: planDigest[:], PlanDigest: planDigest[:], TypedInput: typedInput, SanitizedDiff: []byte("[]"),
		BaseGeneration: int64(0), ResourceFence: int64(0),
		BasePolicyGeneration: signedStepGeneration(uint64(policyGeneration)), TrustGeneration: signedStepGeneration(uint64(trust)),
		RiskLevel: sqlgen.RiskSensitive, Impact: "instant", ChangeCount: 1, Phase: sqlgen.PlanPhaseApplied,
		ExpiresAt: timestamp(time.Now().Add(time.Minute)),
	}); err != nil {
		return work.ID{}, databaseError("could not record quarantine approval plan", err)
	}
	op := ports.Operation{ID: model.OperationID(operation), PlanID: model.PlanID(plan), Scope: intent.Resource.Scope,
		Action: intent.Action, Status: model.PhaseChange{Phase: model.OperationSucceeded}, Generation: 1}
	if err := rows.InsertAuthorized(ctx, ports.AuthorizedOperation{Operation: op, Authorization: ports.OperationAuthorization{
		Subject: subject, Action: op.Action, Scope: op.Scope, PlanDigest: planDigest, PolicyGeneration: policyGeneration,
	}}); err != nil {
		return work.ID{}, err
	}
	return operation, rows.RecordAcceptance(ctx, op.ID)
}

func readQuarantineRelease(ctx context.Context, rows *planRows, agent, incident work.ID) (ports.AgentQuarantineRelease, error) {
	var result ports.AgentQuarantineRelease
	var operation pgtype.UUID
	err := rows.raw.QueryRow(ctx, `
SELECT o.id, o.created_at, o.finished_at
FROM agent_identity_quarantines q JOIN operations o ON (o.org_id,o.id)=(q.org_id,q.release_operation_id)
WHERE q.org_id=$1 AND q.agent_id=$2 AND q.incident_id=$3 AND o.action='releaseAgentQuarantine' AND o.phase='Succeeded'`,
		rows.org(), postgresID(agent), postgresID(incident)).Scan(&operation, &result.CreatedAt, &result.FinishedAt)
	result.Operation = ports.Operation{ID: model.OperationID(operation.Bytes), Scope: rows.session.scope.Ref(),
		Action: quarantineApproval, Status: model.PhaseChange{Phase: model.OperationSucceeded}, Generation: 1}
	return result, databaseError("could not read quarantine release operation", err)
}
