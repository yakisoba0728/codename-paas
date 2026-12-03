package postgres

import (
	"context"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (tx *AgentTx) SaveBuildTerminal(ctx context.Context, r CommittedNodeReceipt) error {
	_, err := tx.tx.Exec(ctx, `
INSERT INTO builder_terminal_receipts (org_id,operation_id,step_no,sequence_no,phase) VALUES ($1,$2,$3,$4,$5)`,
		postgresID(tx.scope.Org), postgresID(r.Operation), signedStepNumber(r.Step), signedStepGeneration(r.Sequence), r.Phase)
	return databaseError("could not pin verified builder receipt", err)
}

type BuildTerminal struct {
	Step        work.StepNumber
	Attempt     uint32
	Agent       work.ID
	Verified    time.Time
	Phase, Code string
}

func (s *Store) BuildTerminal(ctx context.Context, ref ports.SupplyWorkRef, step work.StepNumber) (BuildTerminal, error) {
	var terminal BuildTerminal
	err := s.inWorkerTx(ctx, ref.Organization, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var agent pgtype.UUID
		var attempt, stepNo int32
		err := tx.QueryRow(ctx, `
SELECT t.step_no,r.attempt,r.agent_id,t.verified_at,t.phase,coalesce(r.result_code,'')
FROM builder_terminal_receipts t JOIN work_receipts r USING (org_id,operation_id,step_no,sequence_no,phase)
WHERE t.org_id=$1 AND t.operation_id=$2 AND (t.step_no=$3 OR ($3=0 AND t.step_no>=$4 AND mod(t.step_no-$4,65536)=0))
ORDER BY t.step_no DESC,t.sequence_no DESC LIMIT 1`, postgresID(ref.Organization), postgresID(work.ID(ref.Operation)),
			signedStepNumber(uint32(step)), signedStepNumber(uint32(work.BuildStepStart))).
			Scan(&stepNo, &attempt, &agent, &terminal.Verified, &terminal.Phase, &terminal.Code)
		terminal.Step, terminal.Attempt, terminal.Agent = work.StepNumber(unsignedStepNumber(stepNo)), unsignedStepNumber(attempt), agent.Bytes
		return rowError("could not read builder receipt status", err)
	})
	return terminal, err
}

func (tx *SigningStepTx) BuildTerminalProof(ctx context.Context, step work.StepNumber, attempt uint32) (BuildTerminal, CommittedNodeReceipt, error) {
	var terminal BuildTerminal
	var receipt CommittedNodeReceipt
	var agent, artifact pgtype.UUID
	var digest, content []byte
	var elapsed, resource, lease, nextSeq int64
	var nextAttempt int32
	err := tx.tx.QueryRow(ctx, `
SELECT t.verified_at,t.phase,i.agent_id,i.resource_id,i.resource_generation::bigint,i.lease_fence::bigint,
       i.resource_fence::bigint,i.work_digest::bytea,i.attempt,i.sequence_no::bigint,
       r.report_signing_bytes,r.report_signature,r.report_content_digest::bytea
FROM builder_terminal_receipts t
JOIN work_receipts r USING (org_id,operation_id,step_no,sequence_no,phase)
JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
WHERE t.org_id=$1 AND t.operation_id=$2 AND t.step_no=$3 AND ($4::integer=0 OR i.attempt=$4)
ORDER BY i.sequence_no DESC LIMIT 1`, postgresID(tx.key.OrganizationID), postgresID(work.ID(tx.key.OperationID)),
		signedStepNumber(uint32(step)), signedStepNumber(attempt)).
		Scan(&terminal.Verified, &terminal.Phase, &agent, &artifact, &elapsed, &lease, &resource, &digest, &nextAttempt, &nextSeq,
			&receipt.SigningBytes, &receipt.Signature, &content)
	if err != nil {
		return terminal, receipt, rowError("could not read verified builder receipt evidence", err)
	}
	if len(digest) != 32 || len(content) != 32 {
		return terminal, receipt, ErrTenantScope
	}
	terminal.Agent, terminal.Step, terminal.Attempt = agent.Bytes, step, unsignedStepNumber(nextAttempt)
	receipt.Resource, receipt.Operation, receipt.Phase = artifact.Bytes, work.ID(tx.key.OperationID), terminal.Phase
	receipt.WorkDigest, receipt.ContentDigest = work.Digest(digest), work.Digest(content)
	receipt.Step, receipt.Attempt, receipt.Sequence = uint32(step), terminal.Attempt, unsignedCounter(nextSeq)
	receipt.Generation, receipt.LeaseFence, receipt.ResourceFence = unsignedCounter(elapsed), unsignedCounter(lease), unsignedCounter(resource)
	return terminal, receipt, nil
}
