//go:build integration

package postgres

import (
	"bytes"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

func TestRuntimeSecretStageUsesLatestRoundAndOriginalAcceptance(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	db, err := pgx.Connect(ctx, dsn)
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, db.Close(t.Context())) })
	tx, err := db.Begin(ctx)
	requireOK(t, err)
	t.Cleanup(func() { _ = tx.Rollback(t.Context()) })
	_, err = tx.Exec(ctx, `
CREATE TEMP TABLE step_signing_intents (org_id uuid, operation_id uuid, step_no integer, sequence_no bigint, trust_generation bigint,
    enrollment_generation bigint, agent_id uuid, role text, authorized_action text, delivery_purpose text,
    delivery_key_id bytea, canonical_input bytea, expires_at timestamptz);
CREATE TEMP TABLE signed_envelopes (org_id uuid, operation_id uuid, step_no integer, sequence_no bigint);
CREATE TEMP TABLE work_receipts (org_id uuid, operation_id uuid, step_no integer, sequence_no bigint, phase text,
    report_signing_bytes bytea, report_signature bytea, result_code text, committed_at timestamptz);
CREATE TEMP TABLE agent_progress_checkpoints (org_id uuid, agent_id uuid, enrollment_generation bigint, trust_generation bigint,
    active_session_id uuid);`)
	requireOK(t, err)
	org, operation, agent, session := materialTestID(1), materialTestID(2), materialTestID(3), materialTestID(4)
	key := ports.StepKey{OrganizationID: org, OperationID: ports.OperationID(operation), Step: 4, TrustGeneration: 1}
	base, _ := work.DockerSecretStep(key.Step, 0)
	refresh, _ := work.NextDockerSecretStep(base)
	for _, stage := range []work.StepNumber{base, refresh, base + work.DockerSecretStride} {
		_, err := tx.Exec(ctx, `
WITH intent AS (
    INSERT INTO step_signing_intents VALUES ($1,$2,$3,1,1,1,$4,'workload','DeliverSecret','runtime',$5,$6,now())
    RETURNING org_id,operation_id,step_no,sequence_no
), signed AS (
    INSERT INTO signed_envelopes SELECT * FROM intent
)
INSERT INTO work_receipts
SELECT intent.*, receipts.phase, receipts.proof, '\x01'::bytea, NULL, now()-interval '5 minutes'
FROM intent CROSS JOIN (VALUES ('Accepted','\x02'::bytea),('Completed','\x03'::bytea)) receipts(phase,proof)`,
			postgresID(org), postgresID(operation), signedStepNumber(uint32(stage)), postgresID(agent), make([]byte, 32), []byte{4})
		requireOK(t, err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO agent_progress_checkpoints VALUES ($1,$2,1,1,$3)`, postgresID(org), postgresID(agent), postgresID(session))
	requireOK(t, err)
	stages, err := readDockerSecretStages(ctx, tx, key, 2, true)
	requireOK(t, err)
	if stages[0].Step != refresh || stages[0].Session != session || !stages[0].Fresh || stages[1].Step != 0 ||
		!bytes.Equal(stages[0].Accepted.SigningBytes, []byte{2}) || !bytes.Equal(stages[0].Proof.SigningBytes, []byte{3}) ||
		!bytes.Equal(stages[0].Proof.Input, []byte{4}) {
		t.Fatal("다른 배포 단계나 이전 전달의 증거를 골랐거나, 수락 영수증을 잃었습니다")
	}
	requireOK(t, tx.Rollback(ctx))
}
