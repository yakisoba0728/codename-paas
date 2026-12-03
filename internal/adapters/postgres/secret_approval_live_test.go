package postgres

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

func TestSecretApprovalCompetesAndRollsBack(t *testing.T) {
	ctx, fixture := openFixture(t, API)
	api, err := Open(ctx, fixtureDSN(t, API), API, 2)
	requireOK(t, err)
	t.Cleanup(api.Close)
	plan := ports.PlanRef{6: 0x40, 8: 0x80, 15: 0x91}
	approval := ports.ApprovedValueRef{6: 0x40, 8: 0x80, 15: 0x92}
	stage := ports.StagedValueRef{6: 0x40, 8: 0x80, 15: 0x93}
	seedSecretApproval(t, ctx, fixture, plan, approval, stage)

	abort := errors.New("abort apply")
	consume := func(store *Store, id ports.StagedValueRef, after error) error {
		return store.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			if err := store.ConsumeSecretApproval(ctx, tx, plan, approval, id); err != nil {
				return err
			}
			return after
		})
	}
	wantError(t, consume(api, ports.StagedValueRef{}, nil), errcode.APPROVAL001)
	wantError(t, consume(api, stage, abort), abort)
	_, worker := openFixture(t, Worker)
	wantError(t, consume(worker, stage, nil), errcode.AUTH002)

	start, results := make(chan struct{}), make(chan error, 2)
	var done sync.WaitGroup
	for range 2 {
		done.Go(func() {
			<-start
			results <- consume(api, stage, nil)
		})
	}
	close(start)
	done.Wait()
	close(results)
	var accepted int
	for err := range results {
		if err == nil {
			accepted++
		} else {
			wantError(t, err, errcode.APPROVAL001)
		}
	}
	if accepted != 1 {
		t.Fatalf("accepted = %d, want 1", accepted)
	}
	t.Log("동시 승인 소비 2건 중 1건 커밋, 후속 오류 롤백 및 worker 거부 확인")
}

func seedSecretApproval(t *testing.T, ctx context.Context, store *Store, plan ports.PlanRef, approval ports.ApprovedValueRef, stage ports.StagedValueRef) {
	t.Helper()
	err := store.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx).raw
		org, actor := mustID(orgA), mustID(subjectA)
		planID := postgresID(ports.ID(plan))
		session := postgresID(ports.ID{6: 0x40, 8: 0x80, 15: 0x94})
		challenge := postgresID(ports.ID{6: 0x40, 8: 0x80, 15: 0x95})
		for _, query := range []struct {
			sql  string
			args []any
		}{
			{"SELECT set_config('app.session_id', $1::uuid::text, true)", []any{session}},
			{"INSERT INTO human_sessions VALUES ($1,$2,sha256('r5-secret-approval'::bytea),1,1,now(),now(),now(),now()+interval '10 minutes',NULL)", []any{session, actor}},
			{"INSERT INTO step_up_challenges (id,session_id,operation_id,request_digest,challenge_expires_at) VALUES ($1,$2,'approveApproval',sha256('r5-secret-approval'::bytea),now()+interval '10 minutes')", []any{challenge, session}},
			{"INSERT INTO mfa_consumptions (challenge_id,session_id) VALUES ($1,$2)", []any{challenge, session}},
			{`INSERT INTO change_plans (org_id,id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,
				typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
				SELECT $1,$2,$3,'human','planSecretSet','organization',$1,d,d,d,'{}','[]',1,1,1,'change','instant',1,'Ready',now()+interval '10 minutes'
				FROM (SELECT sha256('r5-secret-approval'::bytea) AS d) digest`, []any{org, planID, actor}},
			{`INSERT INTO staged_secret_values (org_id,plan_id,id,key_id,ciphertext,request_mac,expires_at)
				VALUES ($1,$2,$3,'test',decode(repeat('aa',32),'hex'),sha256('r5-secret-approval'::bytea),now()+interval '10 minutes')`, []any{org, planID, postgresID(ports.ID(stage))}},
			{`INSERT INTO approvals (org_id,id,plan_id,plan_digest,phase,decided_by,mfa_at,mfa_challenge_id,decided_at,expires_at)
				VALUES ($1,$2,$3,sha256('r5-secret-approval'::bytea),'Approved',$4,now(),$5,now(),now()+interval '10 minutes')`,
				[]any{org, postgresID(ports.ID(approval)), planID, actor, challenge}},
		} {
			if _, err := tx.Exec(ctx, query.sql, query.args...); err != nil {
				return err
			}
		}
		return nil
	})
	requireOK(t, err)
}
