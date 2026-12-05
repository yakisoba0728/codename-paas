package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type heldRetryBinding struct {
	Attempt           int32
	WorkDigest        work.Digest
	Agent, Target     work.ID
	Trust, Enrollment int64
	Action            work.ActionKind
}

type heldIntentEvidence struct {
	Step              int32
	Attempt           int32
	Sequence          int64
	Agent, Target     work.ID
	Trust, Enrollment int64
	WorkDigest        work.Digest
	Class, Action     string
	CurrentIdentity   bool
	Quiescent         bool
	RetryAfter        int64 `json:"-"`
	Rejected          bool  `json:"-"` // Both terminal receipts retain the reviewed "confirmed" class.
}

const provedUnacceptedIntent = `NOT EXISTS (SELECT FROM work_receipts report
    WHERE (report.org_id,report.operation_id,report.step_no,report.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no))
AND EXISTS (SELECT FROM agent_progress_checkpoints checkpoint
    WHERE (checkpoint.org_id,checkpoint.agent_id,checkpoint.trust_generation,checkpoint.enrollment_generation)=
          (i.org_id,i.agent_id,i.trust_generation,i.enrollment_generation)
      AND checkpoint.journal_proven_at > i.expires_at + interval '5 seconds')`

func readHeldIntentEvidence(ctx context.Context, tx pgx.Tx, org work.ID, op model.OperationID) ([]heldIntentEvidence, error) {
	rows, err := tx.Query(ctx, `
SELECT i.step_no,i.attempt,i.sequence_no::bigint,i.agent_id,i.target_id,
    i.trust_generation::bigint,i.enrollment_generation::bigint,s.work_digest::bytea,
CASE
    WHEN terminal.phase IS NOT NULL THEN 'confirmed'
    WHEN `+provedUnacceptedIntent+` THEN 'unaccepted'
    WHEN NOT identity.current THEN 'fenced'
    ELSE 'unknown'
END, i.authorized_action, identity.current, pause.until_at <= statement_timestamp(),
    greatest(0,ceil(extract(epoch FROM pause.until_at-statement_timestamp())))::bigint,
    terminal.phase IS NOT DISTINCT FROM 'Rejected' AS rejected
FROM step_signing_intents i
JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
JOIN operation_steps s USING (org_id,operation_id,step_no)
JOIN agents a ON (a.org_id,a.id)=(i.org_id,i.agent_id)
JOIN organizations o ON o.id=i.org_id
JOIN installations installation ON installation.id=o.installation_id
LEFT JOIN LATERAL (
    SELECT r.phase FROM work_receipts r
    WHERE (r.org_id,r.operation_id,r.step_no,r.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)
      AND r.phase IN ('Completed','Rejected')
    ORDER BY (r.phase='Completed') DESC LIMIT 1
) terminal ON true
CROSS JOIN LATERAL (SELECT a.revoked_at IS NULL AND a.approved_at IS NOT NULL AND
    (a.trust_generation,a.enrollment_generation)=(i.trust_generation,i.enrollment_generation)
    AND installation.trust_generation=i.trust_generation AS current) identity
CROSS JOIN LATERAL (SELECT i.expires_at + CASE WHEN i.authorized_action='RunBuild'
    THEN interval '20 minutes 5 seconds' ELSE interval '35 seconds' END AS until_at) pause
WHERE (i.org_id,i.operation_id)=($1,$2) AND s.completed_at IS NULL
ORDER BY i.step_no,i.attempt`, postgresID(org), postgresID(work.ID(op)))
	if err != nil {
		return nil, databaseError("could not read held intent evidence", err)
	}
	result, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (heldIntentEvidence, error) {
		var evidence heldIntentEvidence
		var digest []byte
		err := row.Scan(&evidence.Step, &evidence.Attempt, &evidence.Sequence, &evidence.Agent, &evidence.Target,
			&evidence.Trust, &evidence.Enrollment, &digest, &evidence.Class, &evidence.Action, &evidence.CurrentIdentity,
			&evidence.Quiescent, &evidence.RetryAfter, &evidence.Rejected)
		if err != nil {
			return evidence, err
		}
		if len(digest) != len(evidence.WorkDigest) {
			return evidence, errcode.PLATFORM001
		}
		evidence.WorkDigest = work.Digest(digest)
		return evidence, nil
	})
	return result, databaseError("could not read held intent evidence", err)
}

func (db *tenantTx) reviewUnknownEffect(ctx context.Context, op model.OperationID, resolution deploy.Resolution) (deploymentHold, error) {
	ref := db.session.scope.Ref()
	evidence, err := readHeldIntentEvidence(ctx, db.raw, ref.OrganizationID, op)
	if err != nil {
		return deploymentHold{}, err
	}
	checker := db.store.heldQuarantine
	if db.store.role == API {
		checker = func(ctx context.Context, identity ports.IdentityQuarantineRef) (bool, error) {
			return heldIdentityQuarantined(ctx, db.raw, identity)
		}
	}
	if err := fenceQuarantinedHeldIntents(ctx, ref, evidence, checker); err != nil {
		return deploymentHold{}, err
	}
	return reviewHeldIntents(op, evidence, resolution)
}

func fenceQuarantinedHeldIntents(ctx context.Context, scope model.ScopeRef, evidence []heldIntentEvidence,
	checker ports.IdentityQuarantineChecker) error {
	if checker == nil {
		return nil
	}
	for index := range evidence {
		intent := &evidence[index]
		latest := index+1 == len(evidence) || evidence[index+1].Step != intent.Step
		if (intent.Class == "confirmed" && (!intent.Rejected || !latest)) || !intent.CurrentIdentity || !intent.Quiescent {
			continue
		}
		quarantined, err := checker(ctx, ports.IdentityQuarantineRef{InstallationID: scope.InstallationID, OrganizationID: scope.OrganizationID,
			AgentID: intent.Agent, TrustGeneration: work.Generation(unsignedCounter(intent.Trust)),
			EnrollmentGeneration: work.Generation(unsignedCounter(intent.Enrollment))})
		if err != nil {
			return err
		}
		if quarantined {
			intent.CurrentIdentity = false
			if intent.Class == "unknown" {
				intent.Class = "fenced"
			}
		}
	}
	return nil
}

func reviewHeldIntents(op model.OperationID, evidence []heldIntentEvidence, resolution deploy.Resolution) (deploymentHold, error) {
	if len(evidence) == 0 {
		return deploymentHold{}, errcode.WithDetail(errcode.REQ006, "보류 단계의 효과를 확인 중입니다. 대상 노드를 재연결하여 영수증을 기다리세요.")
	}
	latest := evidence[len(evidence)-1]
	unresolved := false
	for _, intent := range evidence {
		if !intent.Quiescent {
			return deploymentHold{}, errcode.WithDetail(errcode.REQ006, fmt.Sprintf("단계 %d의 대상 %s이 정지할 때까지 %d초 기다리세요.", intent.Step, intent.Target, intent.RetryAfter))
		}
		if resolution == deploy.Retry {
			if intent.Step != latest.Step || (!intent.Rejected && (intent.Class == "confirmed" || !intent.CurrentIdentity)) {
				return deploymentHold{}, errcode.WithDetail(errcode.REQ006, fmt.Sprintf("단계 %d의 대상 %s은 같은 시도로 이어갈 수 없습니다. 영수증을 확인하거나 안전한 경우 건너뛰기·되돌리기를 선택하세요.", intent.Step, intent.Target))
			}
			unresolved = unresolved || !intent.Rejected
		} else if intent.Class == "unknown" {
			return deploymentHold{}, errcode.WithDetail(errcode.REQ006, fmt.Sprintf("단계 %d의 대상 %s을 재연결하여 영수증을 기다리거나 에이전트 교체 뒤 해제하세요.", intent.Step, intent.Target))
		}
	}
	var retry heldRetryBinding
	if resolution == deploy.Retry {
		var err error
		retry, err = bindHeldIntentRetry(latest, unresolved)
		if err != nil {
			return deploymentHold{}, err
		}
	}
	body, err := json.Marshal(evidence)
	if err != nil {
		return deploymentHold{}, err
	}
	return deploymentHold{Parent: op, Step: work.StepNumber(unsignedStepNumber(evidence[0].Step)), Reason: model.ReasonResultUnknown, Retry: retry,
		Evidence: sha256.Sum256(body), Review: describeHeldIntents(evidence, resolution)}, nil
}

func bindHeldIntentRetry(latest heldIntentEvidence, unresolved bool) (heldRetryBinding, error) {
	if !unresolved || !latest.CurrentIdentity {
		return heldRetryBinding{}, errcode.WithDetail(errcode.REQ006, "최신 시도의 신원과 미결 효과를 확인하세요. 안전한 경우 건너뛰거나 되돌리세요.")
	}
	action := heldAction(latest.Action)
	if action == 0 {
		return heldRetryBinding{}, errcode.WithDetail(errcode.REQ006, "이 단계는 기존 동작의 재실행 규칙을 따릅니다.")
	}
	return heldRetryBinding{Attempt: latest.Attempt, WorkDigest: latest.WorkDigest, Agent: latest.Agent,
		Target: latest.Target, Trust: latest.Trust, Enrollment: latest.Enrollment, Action: action}, nil
}

func describeHeldIntents(evidence []heldIntentEvidence, resolution deploy.Resolution) string {
	detail := ""
	for _, intent := range evidence {
		label := map[string]string{"confirmed": "확정", "unaccepted": "미수락 입증", "fenced": "쓰기 주체 차단", "unknown": "노드 결과 불명"}[intent.Class]
		detail += fmt.Sprintf("단계 %d 시도 %d 대상 %s %s. ", intent.Step, intent.Attempt, intent.Target, label)
	}
	if resolution == deploy.Rollback {
		detail += "마지막 정상 리비전과 사용 가능한 시크릿을 확인했습니다. "
	}
	if resolution == deploy.Retry {
		return detail + "같은 단계 키로 재시도합니다. 적용 MFA가 필요합니다."
	}
	return detail + "별도 승인과 적용 MFA가 필요합니다."
}

func heldAction(action string) work.ActionKind {
	switch action {
	case "EnsureRevision":
		return work.ActionEnsureRevision
	case "RetireRevision":
		return work.ActionRetireRevision
	case "SetReplicas":
		return work.ActionSetReplicas
	case "ApplyRoute":
		return work.ActionApplyRoute
	default:
		return 0
	}
}

func appliedHeldRetry(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, prior int32, digest work.Digest) (heldRetryBinding, error) {
	body, err := q.ReadAppliedHeldRetry(ctx, sqlgen.ReadAppliedHeldRetryParams{
		OrgID: postgresID(key.OrganizationID), OperationID: postgresID(work.ID(key.OperationID)),
		StepNo: signedStepNumber(uint32(key.Step)), Attempt: prior, Source: heldSource(key.OperationID),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return heldRetryBinding{}, nil
	}
	if err != nil {
		return heldRetryBinding{}, databaseError("could not read applied held retry", err)
	}
	var reviewed []deploymentHold
	if json.Unmarshal(body, &reviewed) != nil || len(reviewed) != 1 || reviewed[0].Parent != key.OperationID ||
		reviewed[0].Reason != model.ReasonResultUnknown || reviewed[0].Step != key.Step ||
		reviewed[0].Retry.Attempt != prior || reviewed[0].Retry.WorkDigest != digest {
		return heldRetryBinding{}, nil
	}
	return reviewed[0].Retry, nil
}

// insertHeldRetryIntent preserves the original effect and its resource fence.
func insertHeldRetryIntent(ctx context.Context, tx pgx.Tx, lease ports.LeaseFence, input stepIntent, raw []byte) (bool, error) {
	if lease.Attempt <= 1 {
		return false, nil
	}
	key := lease.Key
	prior := signedStepNumber(lease.Attempt - 1)
	retry, err := appliedHeldRetry(ctx, sqlgen.New(tx), key, prior, lease.WorkDigest)
	if err != nil || retry.Attempt == 0 {
		return false, err
	}
	if retry.Agent != input.Agent || retry.Target != input.Target || retry.Trust != signedStepGeneration(uint64(key.TrustGeneration)) ||
		retry.Enrollment != signedStepGeneration(input.Enrollment) || retry.Action != heldAction(input.Action) {
		return true, errcode.PLAN003
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return true, err
	}
	issued := time.Now().UTC().Truncate(time.Microsecond)
	created, err := tx.Exec(ctx, `
INSERT INTO step_signing_intents (org_id,operation_id,step_no,sequence_no,attempt,target_id,agent_id,role,
    resource_id,resource_generation,resource_fence,work_digest,nonce,authorized_action,canonical_input,
    issued_at,expires_at,policy_generation,enrollment_generation,trust_generation,lease_fence)
SELECT i.org_id,i.operation_id,i.step_no,$5::integer::bigint,$5::integer,i.target_id,i.agent_id,i.role,
    i.resource_id,i.resource_generation,i.resource_fence,i.work_digest,$6,i.authorized_action,i.canonical_input,
    $7,$8,i.policy_generation,i.enrollment_generation,i.trust_generation,$9
FROM step_signing_intents i
JOIN resource_fences f ON (f.org_id,f.target_id,f.resource_id,f.resource_generation,f.fence_token,f.work_digest)=
    (i.org_id,i.target_id,i.resource_id,i.resource_generation,i.resource_fence,i.work_digest)
WHERE (i.org_id,i.operation_id,i.step_no,i.attempt)=($1,$2,$3,$4)
  AND (i.resource_id,i.resource_generation,i.canonical_input,i.policy_generation,i.authorized_action)=($10,$11,$12,$13,$14)
  AND i.delivery_secret_id IS NULL`, postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)),
		signedStepNumber(uint32(key.Step)), prior, signedStepNumber(lease.Attempt), nonce[:], issued,
		issued.Add(min(25*time.Second, lease.ExpiresAt.Sub(issued))), signedStepGeneration(uint64(lease.Token)),
		postgresID(input.Resource), signedStepGeneration(input.Generation), raw, signedStepGeneration(input.Policy), input.Action)
	if err != nil {
		return true, databaseError("could not record held retry intent", err)
	}
	if created.RowsAffected() != 1 {
		return true, errcode.PLAN003
	}
	return true, nil
}
