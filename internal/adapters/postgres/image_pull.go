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

type PullDeliveryReceipt struct {
	Phase, Code string
	Fresh       bool
	EnsureSent  bool
}

func (store *Store) ImagePullDeliveryReceipt(ctx context.Context, key ports.StepKey, ensure work.StepNumber) (PullDeliveryReceipt, error) {
	var r PullDeliveryReceipt
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		err := tx.QueryRow(ctx, `
SELECT receipt.phase,coalesce(receipt.result_code,''),receipt.committed_at>statement_timestamp()-interval '120 seconds',
       EXISTS (SELECT FROM signed_envelopes consumption
               WHERE (consumption.org_id,consumption.operation_id,consumption.step_no)=(receipt.org_id,receipt.operation_id,$5))
FROM work_receipts receipt JOIN step_signing_intents intent USING (org_id,operation_id,step_no,sequence_no)
JOIN signed_envelopes signed USING (org_id,operation_id,step_no,sequence_no)
WHERE (receipt.org_id,receipt.operation_id,receipt.step_no)=($1,$2,$3)
  AND intent.trust_generation=$4 AND intent.role='workload' AND intent.authorized_action='DeliverSecret'
  AND receipt.phase IN ('Completed','Rejected','ResultUnknown')
ORDER BY receipt.sequence_no DESC LIMIT 1`, postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)),
			signedStepNumber(uint32(key.Step)), signedStepGeneration(uint64(key.TrustGeneration)),
			signedStepNumber(uint32(ensure))).Scan(&r.Phase, &r.Code, &r.Fresh, &r.EnsureSent)
		return rowError("could not read pull delivery result", err)
	})
	return r, err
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

func (tx *SigningStepTx) PriorImagePull(ctx context.Context, step ManagedStepEvidence, delivery work.StepNumber) (RestartReceipt, work.ID, error) {
	var proof RestartReceipt
	var session pgtype.UUID
	err := tx.tx.QueryRow(ctx, `
SELECT intent.canonical_input,r.report_signing_bytes,r.report_signature,c.active_session_id
FROM step_signing_intents intent JOIN signed_envelopes signed USING (org_id,operation_id,step_no,sequence_no)
JOIN work_receipts r USING (org_id,operation_id,step_no,sequence_no)
JOIN agent_progress_checkpoints c ON (c.org_id,c.agent_id,c.enrollment_generation,c.trust_generation)
  =(r.org_id,r.agent_id,intent.enrollment_generation,intent.trust_generation)
WHERE (intent.org_id,intent.operation_id,intent.step_no,intent.agent_id,intent.target_id,intent.resource_id,intent.resource_generation)
      =($1,$2,$3,$4,$5,$6,$7)
  AND intent.role='workload' AND intent.authorized_action='DeliverSecret' AND intent.delivery_secret_version_id=$8
  AND r.phase='Completed' AND r.committed_at>statement_timestamp()-interval '120 seconds'
ORDER BY intent.sequence_no DESC LIMIT 1`, postgresID(tx.key.OrganizationID), postgresID(work.ID(tx.key.OperationID)),
		signedStepNumber(uint32(delivery)), postgresID(step.Agent), postgresID(step.Target), postgresID(step.Resource),
		signedStepGeneration(step.Generation), postgresID(step.PullVersion)).Scan(&proof.Input, &proof.SigningBytes, &proof.Signature, &session)
	return proof, session.Bytes, rowError("could not read signed pull delivery receipt", err)
}
