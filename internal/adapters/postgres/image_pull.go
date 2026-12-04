package postgres

import (
	"context"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (store *Store) WithImagePullMaterial(ctx context.Context, key ports.StepKey, input DockerStep,
	use func(ports.SecretVersionRef, ports.StorageCiphertext, [32]byte) error) error {
	return store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		version := ports.SecretVersionRef{SecretID: input.PullSecret, VersionID: input.PullVersion, Purpose: "registry-pull"}
		var payload ports.StorageCiphertext
		var public []byte
		err := tx.QueryRow(ctx, `
SELECT payload.key_id,payload.ciphertext,s.public_key
FROM approved_registry_pulls approval
JOIN registry_accounts r ON (r.org_id,r.id,r.generation,r.pull_version_id)
    =(approval.org_id,approval.registry_id,approval.registry_generation,approval.version_id)
JOIN secret_versions v ON (v.org_id,v.id)=(approval.org_id,approval.version_id)
JOIN secret_payloads payload ON (payload.org_id,payload.version_id)=(v.org_id,v.id)
JOIN agent_sealing_keys s ON s.org_id=v.org_id AND s.agent_id=$4 AND s.enrollment_generation=$5 AND s.key_id=$6
JOIN agents a ON (a.org_id,a.id,a.enrollment_generation,a.trust_generation)=(s.org_id,s.agent_id,s.enrollment_generation,$7)
WHERE (approval.org_id,approval.operation_id,approval.version_id,v.secret_id)=($1,$2,$3,$8)
  AND v.purpose='registry-pull' AND v.revoked_at IS NULL AND s.revoked_at IS NULL AND s.retired_at IS NULL AND a.revoked_at IS NULL`,
			postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), postgresID(version.VersionID),
			postgresID(input.Agent), signedStepGeneration(input.Enrollment), input.PullKey[:], signedStepGeneration(uint64(key.TrustGeneration)),
			postgresID(version.SecretID)).Scan(&payload.KeyID, &payload.Data, &public)
		defer clear(payload.Data)
		if err != nil || len(public) != 32 {
			return errcode.New(errcode.RUN002, err)
		}
		return use(version, payload, [32]byte(public))
	})
}

type ImagePullStage struct {
	Proof          RestartReceipt
	Session        work.ID
	Phase, Code    string
	Fresh, Expired bool
}

func (store *Store) ImagePullStages(ctx context.Context, key ports.StepKey, delivery, ensure work.StepNumber) (ImagePullStage, ImagePullStage, error) {
	var staged, consumed ImagePullStage
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var err error
		staged, err = readImagePullStage(ctx, tx, key, delivery, "DeliverSecret")
		if err != nil {
			return err
		}
		consumed, err = readImagePullStage(ctx, tx, key, ensure, "EnsureRevision")
		return err
	})
	return staged, consumed, err
}

// A blank phase means the signer has not issued this step. A pending phase
// means it issued work whose result has not been settled.
func readImagePullStage(ctx context.Context, tx pgx.Tx, key ports.StepKey, stage work.StepNumber, action string) (ImagePullStage, error) {
	var row ImagePullStage
	var session pgtype.UUID
	err := tx.QueryRow(ctx, `
SELECT i.canonical_input,r.report_signing_bytes,r.report_signature,c.active_session_id,
       CASE WHEN i.step_no IS NULL THEN '' ELSE coalesce(r.phase,'pending') END,coalesce(r.result_code,''),
       coalesce(r.committed_at>statement_timestamp()-interval '120 seconds',false),
       coalesce(i.expires_at<=statement_timestamp()-interval '120 seconds',false)
FROM (SELECT 1) AS result LEFT JOIN LATERAL (
    SELECT intent.* FROM step_signing_intents intent JOIN signed_envelopes USING (org_id,operation_id,step_no,sequence_no)
    WHERE (intent.org_id,intent.operation_id,intent.step_no,intent.trust_generation)=($1,$2,$3,$4)
      AND intent.role='workload' AND intent.authorized_action=$5 ORDER BY intent.sequence_no DESC LIMIT 1
) i ON true
LEFT JOIN work_receipts r ON (r.org_id,r.operation_id,r.step_no,r.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)
  AND r.phase IN ('Completed','Rejected','ResultUnknown')
LEFT JOIN agent_progress_checkpoints c ON (c.org_id,c.agent_id,c.enrollment_generation,c.trust_generation)
  =(i.org_id,i.agent_id,i.enrollment_generation,i.trust_generation)`,
		postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), signedStepNumber(uint32(stage)),
		signedStepGeneration(uint64(key.TrustGeneration)), action).
		Scan(&row.Proof.Input, &row.Proof.SigningBytes, &row.Proof.Signature, &session, &row.Phase, &row.Code, &row.Fresh, &row.Expired)
	row.Session = session.Bytes
	return row, databaseError("could not read private pull stage", err)
}

func (tx *SigningStepTx) ImagePullStage(ctx context.Context, stage work.StepNumber, action string) (ImagePullStage, error) {
	return readImagePullStage(ctx, tx.tx, tx.key, stage, action)
}

func (store *Store) CompletedImagePullStep(ctx context.Context, key ports.StepKey, target, agent work.ID,
	steps []int32) (work.StepNumber, error) {
	var step int32
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		err := tx.QueryRow(ctx, `
SELECT i.step_no FROM step_signing_intents i
JOIN signed_envelopes USING (org_id,operation_id,step_no,sequence_no)
JOIN work_receipts r USING (org_id,operation_id,step_no,sequence_no)
WHERE (i.org_id,i.operation_id,i.trust_generation,i.target_id,i.agent_id)=($1,$2,$3,$4,$5)
  AND i.step_no=ANY($6::integer[]) AND i.role='workload' AND i.authorized_action='EnsureRevision'
  AND r.phase='Completed' AND r.result_code IS NULL
ORDER BY i.step_no DESC LIMIT 1`, postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)),
			signedStepGeneration(uint64(key.TrustGeneration)), postgresID(target), postgresID(agent), steps).Scan(&step)
		return rowError("could not find successful private prepare", err)
	})
	return work.StepNumber(unsignedStepNumber(step)), err
}

func (store *Store) ImagePullDraft(ctx context.Context, key ports.StepKey, input DockerStep) ([]byte, error) {
	var draft []byte
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		err := tx.QueryRow(ctx, `
SELECT intent.canonical_input
FROM operation_steps step JOIN step_signing_intents intent USING (org_id,operation_id,step_no,attempt)
WHERE (step.org_id,step.operation_id,step.step_no)=($1,$2,$3)
  AND intent.authorized_action='DeliverSecret' AND intent.delivery_key_id=$4 AND intent.delivery_secret_version_id=$5`,
			postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), signedStepNumber(uint32(key.Step)),
			input.PullKey[:], postgresID(input.PullVersion)).Scan(&draft)
		return rowError("could not read prepared pull delivery", err)
	})
	return draft, err
}
