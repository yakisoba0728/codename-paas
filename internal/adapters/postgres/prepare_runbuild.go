package postgres

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type BuildDraft struct {
	Input         []byte
	Signed        bool
	Attempt       uint32
	Holder, Agent work.ID
	Lease         ports.LeaseFence
}

func (store *Store) BuildDraft(ctx context.Context, key ports.StepKey) (BuildDraft, error) {
	var result BuildDraft
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var expires pgtype.Timestamptz
		var holder, agent pgtype.UUID
		var fence int64
		var attempt int32
		var digest []byte
		err := tx.QueryRow(ctx, `
SELECT step.attempt,step.lease_holder,step.lease_expires_at,step.lease_fence::bigint,step.work_digest::bytea,step.agent_id,
       intent.canonical_input,signed.signature IS NOT NULL
FROM operation_steps step
LEFT JOIN step_signing_intents intent USING (org_id,operation_id,step_no,attempt)
LEFT JOIN signed_envelopes signed ON (signed.org_id,signed.operation_id,signed.step_no,signed.sequence_no)
                                   =(intent.org_id,intent.operation_id,intent.step_no,intent.sequence_no)
WHERE step.org_id=$1 AND step.operation_id=$2 AND step.step_no=$3`, postgresID(key.OrganizationID),
			postgresID(work.ID(key.OperationID)), signedStepNumber(uint32(key.Step))).
			Scan(&attempt, &holder, &expires, &fence, &digest, &agent, &result.Input, &result.Signed)
		if err != nil {
			return rowError("could not read build dispatch state", err)
		}
		if len(digest) != 32 {
			return ErrTenantScope
		}
		result.Attempt, result.Holder, result.Agent = unsignedStepNumber(attempt), holder.Bytes, agent.Bytes
		result.Lease = ports.LeaseFence{Key: key, Token: work.ResourceFence(unsignedCounter(fence)), Attempt: result.Attempt,
			ExpiresAt: expires.Time, WorkDigest: work.Digest(digest)}
		return nil
	})
	return result, err
}

func (store *Store) AcquireBuildStep(ctx context.Context, key ports.StepKey, expected uint32) (ports.LeaseFence, error) {
	var fence ports.LeaseFence
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		if err := q.LockStepSigning(ctx, sqlgen.LockStepSigningParams(stepParams(key))); err != nil {
			return databaseError("could not lock build step signing", err)
		}
		step, err := store.lockStep(ctx, q, key)
		if err != nil {
			return err
		}
		if step.LeaseLive || unsignedStepNumber(step.Attempt)+1 != expected {
			return ErrLeaseBusy
		}
		if step.SignedExists {
			err := checkRejectedBuildLease(ctx, tx, key, step.Attempt)
			if err != nil {
				return err
			}
		}
		result, err := q.AcquireStep(ctx, sqlgen.AcquireStepParams{
			OrgID: postgresID(key.OrganizationID), OperationID: postgresID(work.ID(key.OperationID)), StepNo: signedStepNumber(uint32(key.Step)),
			HolderID: postgresID(key.HolderID), TtlMicros: float64(store.leaseTTL.Microseconds()),
		})
		if err != nil {
			return databaseError("could not acquire build step", err)
		}
		fence = ports.LeaseFence{Key: key, Token: work.ResourceFence(unsignedCounter(result.LeaseFence)), Attempt: unsignedStepNumber(result.Attempt),
			ExpiresAt: result.LeaseExpiresAt.Time, WorkDigest: work.Digest(result.WorkDigest)}
		return nil
	})
	return fence, err
}

func checkRejectedBuildLease(ctx context.Context, tx pgx.Tx, key ports.StepKey, attempt int32) error {
	var permitted bool
	err := tx.QueryRow(ctx, `
SELECT EXISTS (
  SELECT FROM builder_terminal_receipts t JOIN work_receipts r USING (org_id,operation_id,step_no,sequence_no,phase)
  WHERE t.org_id=$1 AND t.operation_id=$2 AND t.step_no=$3 AND r.attempt=$4 AND t.phase='Rejected'
    AND r.result_code='E-RUN-002' AND t.verified_at <= statement_timestamp()-interval '5 minutes'
)`, postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), signedStepNumber(uint32(key.Step)), attempt).Scan(&permitted)
	if err != nil {
		return databaseError("could not check builder retry", err)
	}
	if !permitted {
		return ErrLeaseBusy
	}
	return nil
}

func (store *Store) ProposeBuildStep(ctx context.Context, fence ports.LeaseFence, node BuildNode, artifact work.ID,
	raw []byte, material *BuildMaterial) error {
	key := fence.Key
	return store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		step, err := store.lockStep(ctx, q, key)
		if err != nil {
			return err
		}
		if !matchesDockerStepLease(step, fence) || step.AgentID.Bytes != node.Agent || step.TargetID.Bytes != node.Target {
			return ErrFenceLost
		}
		if step.IntentExists {
			return nil
		}
		token, err := claimBuildFence(ctx, tx, fence, node.Target, artifact)
		if err != nil {
			return err
		}
		return insertBuildIntent(ctx, tx, fence, node, artifact, token, raw, material)
	})
}

func claimBuildFence(ctx context.Context, tx pgx.Tx, lease ports.LeaseFence, target, artifact work.ID) (int64, error) {
	var token int64
	err := tx.QueryRow(ctx, `
INSERT INTO resource_fences (org_id,target_id,resource_id,resource_generation,fence_token,work_digest)
VALUES ($1,$2,$3,1,1,$4)
ON CONFLICT (org_id,target_id,resource_id) DO UPDATE
SET fence_token=resource_fences.fence_token+1,work_digest=excluded.work_digest
WHERE resource_fences.resource_generation=1 AND EXISTS (
  SELECT FROM step_signing_intents prior
  WHERE (prior.org_id,prior.target_id,prior.resource_id,prior.resource_fence,prior.work_digest)
        =($1,$2,$3,resource_fences.fence_token,resource_fences.work_digest) AND prior.operation_id=$5 AND prior.role='builder'
    AND (EXISTS (
        SELECT FROM builder_terminal_receipts t WHERE (t.org_id,t.operation_id,t.step_no,t.sequence_no)
          =(prior.org_id,prior.operation_id,prior.step_no,prior.sequence_no))
      OR (prior.expires_at<=statement_timestamp() AND NOT EXISTS (
        SELECT FROM signed_envelopes e WHERE (e.org_id,e.operation_id,e.step_no,e.sequence_no)
          =(prior.org_id,prior.operation_id,prior.step_no,prior.sequence_no))))
)
RETURNING fence_token::bigint`, postgresID(lease.Key.OrganizationID), postgresID(target), postgresID(artifact), lease.WorkDigest[:],
		postgresID(work.ID(lease.Key.OperationID))).Scan(&token)
	return token, rowError("could not take the builder resource fence", err)
}

func insertBuildIntent(ctx context.Context, tx pgx.Tx, lease ports.LeaseFence, node BuildNode, artifact work.ID,
	token int64, raw []byte, material *BuildMaterial) error {
	var nonce [32]byte
	rand.Read(nonce[:])
	now := time.Now().UTC().Truncate(time.Microsecond)
	expires := now.Add(25 * time.Second)
	if lease.ExpiresAt.Before(expires) {
		expires = lease.ExpiresAt
	}
	if !expires.After(now) {
		return ErrFenceLost
	}
	var keyID []byte
	var secret, version pgtype.UUID
	var purpose pgtype.Text
	action := "RunBuild"
	if material != nil {
		action = "DeliverSecret"
		keyID = node.KeyID[:]
		secret, version = postgresID(material.Ref.SecretID), postgresID(material.Ref.VersionID)
		purpose = pgtype.Text{String: string(material.Ref.Purpose), Valid: true}
	}
	step := lease.Key
	_, err := tx.Exec(ctx, `
INSERT INTO step_signing_intents (org_id,operation_id,step_no,sequence_no,attempt,target_id,agent_id,role,
resource_id,resource_generation,resource_fence,work_digest,nonce,authorized_action,canonical_input,issued_at,expires_at,
policy_generation,enrollment_generation,trust_generation,lease_fence,delivery_key_id,delivery_secret_id,delivery_secret_version_id,delivery_purpose)
VALUES ($1,$2,$3,$4,$5,$6,$7,'builder',$8,1,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)`,
		postgresID(step.OrganizationID), postgresID(work.ID(step.OperationID)), signedStepNumber(uint32(step.Step)), signedStepGeneration(uint64(lease.Attempt)),
		signedStepNumber(lease.Attempt), postgresID(node.Target), postgresID(node.Agent), postgresID(artifact), token, lease.WorkDigest[:], nonce[:], action, raw, now, expires,
		signedStepGeneration(uint64(node.Policy)), signedStepGeneration(uint64(node.Enrollment)), signedStepGeneration(uint64(step.TrustGeneration)),
		signedStepGeneration(uint64(lease.Token)), keyID, secret, version, purpose)
	return databaseError("could not record build work proposal", err)
}

func (tx *tenantTx) builderReceiptAction(ctx context.Context, key ports.StepKey, attempt uint32) (string, error) {
	if _, _, _, ok := work.BuildStepPosition(key.Step); !ok {
		return "", nil
	}
	var action string
	err := tx.raw.QueryRow(ctx, `
SELECT i.authorized_action FROM signed_envelopes e JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
WHERE e.org_id=$1 AND e.operation_id=$2 AND e.step_no=$3 AND i.attempt=$4 AND i.role='builder'`,
		postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), signedStepNumber(uint32(key.Step)), signedStepNumber(attempt)).Scan(&action)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return action, databaseError("could not read builder receipt action", err)
}

func (tx *tenantTx) finishBuildReceipt(ctx context.Context, key ports.StepKey, fence ports.LeaseFence, receipt ports.StepReceipt) (bool, error) {
	action, err := tx.builderReceiptAction(ctx, key, fence.Attempt)
	if err != nil || action == "" {
		return false, err
	}

	code := receipt.Result.Code
	completed := receipt.Result.Outcome == runtime.OutcomeObserved
	if err := clearStepLease(ctx, tx.queries, fence, completed); err != nil {
		return true, err
	}
	if code == "" || code == string(errcode.RUN002) {
		return true, nil
	}
	failure, eventCode := buildFailureRecord(action, completed, errcode.Code(code))
	return true, databaseError("could not settle build failure", tx.queries.RecordBuildFailure(ctx, sqlgen.RecordBuildFailureParams{
		TargetOrgID: postgresID(key.OrganizationID), OperationID: postgresID(work.ID(key.OperationID)),
		FailureClass: pgtype.Text{String: failure, Valid: true}, Code: eventCode,
	}))
}

func buildFailureRecord(action string, completed bool, code errcode.Code) (failure, eventCode string) {
	if action == "RunBuild" && completed {
		switch string(code) {
		case string(errcode.BUILD001):
			return "user_build", string(code)
		case string(errcode.BUILD002):
			return model.FailureResourceUnavailable, string(code)
		}
	}
	return "platform_build", ""
}
