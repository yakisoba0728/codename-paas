package postgres

import (
	"context"
	"errors"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func finishDockerStepSecrets(ctx context.Context, tx pgx.Tx, key ports.StepKey, rows pgx.Rows, source *DockerStep) error {
	if err := rows.Err(); err != nil {
		return databaseError("could not finish planned worker step", err)
	}
	if source.Stage == StageDrain || source.PullDelivery {
		return nil
	}
	var err error
	source.RuntimeSecrets, err = readDockerSecretBindings(ctx, tx, key.OrganizationID, source.Revision, source.Service)
	return err
}

func loadDockerStepWithSecretDelivery(ctx context.Context, tx pgx.Tx, key ports.StepKey) (DockerStep, error) {
	ensure, index, delivery := work.ParseDockerSecretStep(key.Step)
	if !delivery {
		return loadDockerStep(ctx, tx, key)
	}
	key.Step = ensure
	source, err := loadDockerStep(ctx, tx, key)
	if err != nil {
		return DockerStep{}, err
	}
	bindings, err := source.RuntimeSecrets.Bindings()
	if err != nil || index >= len(bindings) || source.Stage != StagePrepare || !source.Lifecycle || source.PullKey == (work.Digest{}) {
		return DockerStep{}, errcode.SECRET001
	}
	source.RuntimeDelivery = bindings[index]
	return source, nil
}

type DockerSecretStage struct {
	ImagePullStage
	Step     work.StepNumber
	Attempt  uint32
	Seal     work.Digest
	Accepted RestartReceipt
	// Unaccepted means the node journal proved, after the envelope expired,
	// that it never accepted this delivery.
	Unaccepted bool
}

func (store *Store) DockerSecretStages(ctx context.Context, key ports.StepKey, count int) ([]DockerSecretStage, bool, error) {
	var stages []DockerSecretStage
	var issued bool
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		err := tx.QueryRow(ctx, `
SELECT EXISTS (SELECT FROM step_signing_intents intent JOIN signed_envelopes USING (org_id,operation_id,step_no,sequence_no)
 WHERE (intent.org_id,intent.operation_id,intent.step_no,intent.trust_generation)=($1,$2,$3,$4)
   AND intent.role='workload' AND intent.authorized_action='EnsureRevision')`,
			postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), signedStepNumber(uint32(key.Step)),
			signedStepGeneration(uint64(key.TrustGeneration))).Scan(&issued)
		if err != nil || issued {
			return databaseError("could not check the runtime secret consumer", err)
		}
		stages, err = readDockerSecretStages(ctx, tx, key, count, false)
		return err
	})
	return stages, issued, err
}

func (tx *SigningStepTx) DockerSecretStages(ctx context.Context, ensure work.StepNumber, count int) ([]DockerSecretStage, error) {
	key := tx.key
	key.Step = ensure
	return readDockerSecretStages(ctx, tx.tx, key, count, true)
}

func readDockerSecretStages(ctx context.Context, tx pgx.Tx, key ports.StepKey, count int, includeInput bool) ([]DockerSecretStage, error) {
	base, ok := work.DockerSecretStep(key.Step, 0)
	if !ok || count < 1 || count > work.MaxRuntimeSecrets {
		return nil, errcode.SECRET001
	}
	rows, err := tx.Query(ctx, `
WITH latest AS (
    SELECT DISTINCT ON (item_index) intent.*, mod(intent.step_no-$4::integer,$5::integer) AS item_index
    FROM step_signing_intents intent JOIN signed_envelopes USING (org_id,operation_id,step_no,sequence_no)
    WHERE (intent.org_id,intent.operation_id,intent.trust_generation)=($1,$2,$3)
      AND intent.step_no >= $4 AND intent.step_no < $4 + $5 * $6::integer
      AND mod(intent.step_no-$4,$5) < $7::integer
      AND intent.role='workload' AND intent.authorized_action='DeliverSecret' AND intent.delivery_purpose='runtime'
    ORDER BY item_index,intent.step_no DESC,intent.sequence_no DESC
)
SELECT i.item_index,i.step_no,i.attempt,i.delivery_key_id,c.active_session_id,
       CASE WHEN $8::boolean THEN i.canonical_input END,
       accepted.report_signing_bytes,accepted.report_signature,terminal.report_signing_bytes,terminal.report_signature,
       coalesce(terminal.phase,'pending'),coalesce(terminal.result_code,''),
       coalesce(accepted.committed_at > statement_timestamp() - make_interval(secs => $9),false),
       i.expires_at <= statement_timestamp() - interval '120 seconds',
       coalesce((`+provedUnacceptedIntent+`),false)
FROM latest i
LEFT JOIN work_receipts accepted ON (accepted.org_id,accepted.operation_id,accepted.step_no,accepted.sequence_no)
    =(i.org_id,i.operation_id,i.step_no,i.sequence_no) AND accepted.phase='Accepted'
LEFT JOIN work_receipts terminal ON (terminal.org_id,terminal.operation_id,terminal.step_no,terminal.sequence_no)
    =(i.org_id,i.operation_id,i.step_no,i.sequence_no) AND terminal.phase IN ('Completed','Rejected','ResultUnknown')
LEFT JOIN agent_progress_checkpoints c ON (c.org_id,c.agent_id,c.enrollment_generation,c.trust_generation)
    =(i.org_id,i.agent_id,i.enrollment_generation,i.trust_generation)`,
		postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), signedStepGeneration(uint64(key.TrustGeneration)),
		signedStepNumber(uint32(base)), work.DockerSecretRoundSize, work.DockerSecretRounds, count, includeInput,
		(work.RuntimeSecretStagingTTL - 30*time.Second).Seconds())
	if err != nil {
		return nil, databaseError("could not read Docker runtime secret stages", err)
	}
	defer rows.Close()
	stages := make([]DockerSecretStage, count)
	for rows.Next() {
		var index, physical, attempt int32
		var session pgtype.UUID
		var seal []byte
		var stage DockerSecretStage
		if err := rows.Scan(&index, &physical, &attempt, &seal, &session, &stage.Proof.Input,
			&stage.Accepted.SigningBytes, &stage.Accepted.Signature, &stage.Proof.SigningBytes, &stage.Proof.Signature,
			&stage.Phase, &stage.Code, &stage.Fresh, &stage.Expired, &stage.Unaccepted); err != nil {
			return nil, databaseError("could not read Docker runtime secret stage", err)
		}
		if index < 0 || int(index) >= count || len(seal) != len(stage.Seal) {
			return nil, errcode.SECRET001
		}
		stage.Step, stage.Attempt, stage.Session, stage.Seal = work.StepNumber(unsignedStepNumber(physical)), unsignedStepNumber(attempt), session.Bytes, work.Digest(seal)
		stages[index] = stage
	}
	return stages, databaseError("could not finish Docker runtime secret stages", rows.Err())
}

func (store *Store) DockerSecretDraft(ctx context.Context, key ports.StepKey, binding DockerSecretBinding, seal work.Digest) ([]byte, error) {
	var draft []byte
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		err := tx.QueryRow(ctx, `
SELECT intent.canonical_input
FROM operation_steps step JOIN step_signing_intents intent USING (org_id,operation_id,step_no,attempt)
WHERE (step.org_id,step.operation_id,step.step_no)=($1,$2,$3)
  AND intent.authorized_action='DeliverSecret' AND intent.delivery_purpose='runtime'
  AND intent.delivery_key_id=$4 AND intent.delivery_secret_id=$5 AND intent.delivery_secret_version_id=$6`,
			postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), signedStepNumber(uint32(key.Step)),
			seal[:], postgresID(binding.Secret), postgresID(binding.Ref.Version)).Scan(&draft)
		return rowError("could not read prepared runtime secret delivery", err)
	})
	return draft, err
}

func lockRuntimeSecret(ctx context.Context, tx pgx.Tx, org, secret work.ID, exclusive bool) error {
	query := "SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))"
	if exclusive {
		query = "SELECT pg_advisory_xact_lock(hashtextextended($1,0))"
	}
	_, err := tx.Exec(ctx, query, "runtime-secret:"+org.String()+":"+secret.String())
	return databaseError("could not lock runtime secret version", err)
}

func isDockerSecretDelivery(step work.StepNumber) bool {
	_, _, ok := work.ParseDockerSecretStep(step)
	return ok
}

func (tx *SigningStepTx) RuntimeSecretBindings(ctx context.Context, e ManagedStepEvidence) (DockerSecretBindings, error) {
	bindings, err := readDockerSecretBindings(ctx, tx.tx, tx.key.OrganizationID, e.Revision, e.Service)
	if err != nil || bindings == "" {
		return bindings, err
	}
	refs, err := bindings.Bindings()
	if err != nil {
		return "", err
	}
	seen := make(map[work.ID]bool, len(refs))
	for _, binding := range refs {
		if !seen[binding.Secret] {
			if err := lockRuntimeSecret(ctx, tx.tx, tx.key.OrganizationID, binding.Secret, false); err != nil {
				return "", err
			}
			seen[binding.Secret] = true
		}
	}
	current, err := readDockerSecretBindings(ctx, tx.tx, tx.key.OrganizationID, e.Revision, e.Service)
	if err != nil || current != bindings {
		return "", errors.Join(errcode.SECRET001, err)
	}
	return bindings, nil
}

// acquireDockerStep leases a Docker step, admitting the single reissue of a
// rejected runtime delivery.
func (store *Store) acquireDockerStep(ctx context.Context, tx pgx.Tx, q *sqlgen.Queries, key ports.StepKey) (ports.LeaseFence, error) {
	rejected, err := rejectedRuntimeDelivery(ctx, tx, key)
	if err != nil {
		return ports.LeaseFence{}, err
	}
	return store.acquireStepAfter(ctx, q, key, rejected)
}

// rejectedRuntimeDelivery reports whether the first attempt of a runtime
// delivery ended in a Rejected receipt. Such a delivery had no effect, so the
// same step key may be issued once more.
func rejectedRuntimeDelivery(ctx context.Context, tx pgx.Tx, key ports.StepKey) (bool, error) {
	if !isDockerSecretDelivery(key.Step) {
		return false, nil
	}
	var rejected bool
	err := tx.QueryRow(ctx, `
SELECT EXISTS (SELECT FROM operation_steps s
    JOIN work_receipts r ON (r.org_id,r.operation_id,r.step_no,r.attempt,r.work_digest)=(s.org_id,s.operation_id,s.step_no,s.attempt,s.work_digest)
    WHERE (s.org_id,s.operation_id,s.step_no)=($1,$2,$3) AND s.attempt=1 AND s.completed_at IS NULL AND r.phase='Rejected'
      AND NOT EXISTS (SELECT FROM work_receipts done
          WHERE (done.org_id,done.operation_id,done.step_no)=(s.org_id,s.operation_id,s.step_no) AND done.phase='Completed'))`,
		postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), signedStepNumber(uint32(key.Step))).Scan(&rejected)
	return rejected, databaseError("could not check a rejected runtime delivery", err)
}

// SettleSupersededRuntimeDelivery completes an unfinished runtime delivery
// step whose effect is confirmed absent: the journal proved it unaccepted, or
// the caller verified that its receipts belong to an ended session. The next
// delivery round replaces it, so its missing receipt must not hold the work.
func (store *Store) SettleSupersededRuntimeDelivery(ctx context.Context, key ports.StepKey, endedSession bool) error {
	if !isDockerSecretDelivery(key.Step) {
		return errcode.WORK001
	}
	return store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		if _, err := store.lockOperation(ctx, q, key); err != nil {
			return err
		}
		return settleSupersededRuntimeDelivery(ctx, tx, key, endedSession)
	})
}

func settleSupersededRuntimeDelivery(ctx context.Context, tx pgx.Tx, key ports.StepKey, endedSession bool) error {
	_, err := tx.Exec(ctx, `
UPDATE operation_steps s SET completed_at=clock_timestamp(), lease_holder=NULL, lease_expires_at=NULL
FROM step_signing_intents i JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
WHERE (s.org_id,s.operation_id,s.step_no)=($1,$2,$3) AND s.completed_at IS NULL
  AND (i.org_id,i.operation_id,i.step_no,i.attempt,i.lease_fence)=(s.org_id,s.operation_id,s.step_no,s.attempt,s.lease_fence)
  AND i.authorized_action='DeliverSecret' AND i.delivery_purpose IN ('runtime','registry-pull')
  AND NOT EXISTS (SELECT FROM work_receipts r WHERE (r.org_id,r.operation_id,r.step_no)=(s.org_id,s.operation_id,s.step_no)
      AND r.phase IN ('Completed','Rejected'))
  AND (($4::boolean AND EXISTS (SELECT FROM work_receipts r
          WHERE (r.org_id,r.operation_id,r.step_no,r.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)))
       OR (`+provedUnacceptedIntent+`))`,
		postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), signedStepNumber(uint32(key.Step)), endedSession)
	return databaseError("could not settle a superseded runtime delivery", err)
}
