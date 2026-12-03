package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func TestSecretApprovalCompetesAndRollsBack(t *testing.T) {
	ctx, fixture := openFixture(t, API)
	api, err := Open(ctx, fixtureDSN(t, API), API, 2)
	requireOK(t, err)
	t.Cleanup(api.Close)
	plan := ports.PlanRef{6: 0x40, 8: 0x80, 15: 0x91}
	approval := ports.ApprovedValueRef{6: 0x40, 8: 0x80, 15: 0x92}
	stage := ports.StagedValueRef{6: 0x40, 8: 0x80, 15: 0x93}
	version := ports.SecretVersionRef{SecretID: materialTestID(91), VersionID: materialTestID(92), Purpose: "runtime"}
	seedSecretApproval(t, ctx, fixture, plan, approval, SecretPromotionBinding{Stage: stage, Version: version})
	testStageUnavailable(t, ctx, api, plan)
	testStageReplay(t, ctx, api, plan, stage, version)
	requireOK(t, api.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		_, err := tx.(*tenantTx).raw.Exec(ctx, "UPDATE change_plans SET phase='Ready' WHERE id=$1", postgresID(ports.ID(plan)))
		return err
	}))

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
	requireOK(t, api.InTenantTx(ctx, scopeA, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		ref, err := tx.Secrets().SecretVersion(ctx, version.VersionID)
		requireOK(t, err)
		if ref != version {
			t.Fatalf("promoted version = %v", ref)
		}
		return checkClearedStage(ctx, tx.(*tenantTx), plan)
	}))
	t.Log("동시 승인 소비 2건 중 1건 커밋, 버전 기록·임시 암호문 제거·롤백 및 worker 거부 확인")
}

func seedSecretApproval(t *testing.T, ctx context.Context, store *Store, plan ports.PlanRef, approval ports.ApprovedValueRef, binding SecretPromotionBinding) {
	t.Helper()
	input, err := json.Marshal(map[string]SecretPromotionBinding{"secretPromotion": binding})
	requireOK(t, err)
	err = store.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx).raw
		org, actor := mustID(orgA), mustID(subjectA)
		planID := postgresID(ports.ID(plan))
		session := postgresID(ports.ID{6: 0x40, 8: 0x80, 15: 0x94})
		challenge := postgresID(ports.ID{6: 0x40, 8: 0x80, 15: 0x95})
		for _, query := range []struct {
			sql  string
			args []any
		}{
			{"SELECT set_config('app.session_id', $1::uuid::text, true), set_config('app.stage_plan_id', $2::uuid::text, true)", []any{session, planID}},
			{"INSERT INTO secret_refs (org_id,id,secret_key,delivery_mode) VALUES ($1,$2,'R5_APPROVED','file')", []any{org, postgresID(binding.Version.SecretID)}},
			{"INSERT INTO human_sessions VALUES ($1,$2,sha256('r5-secret-approval'::bytea),1,1,now(),now(),now(),now()+interval '10 minutes',NULL)", []any{session, actor}},
			{"INSERT INTO step_up_challenges (id,session_id,operation_id,request_digest,challenge_expires_at) VALUES ($1,$2,'approveApproval',sha256('r5-secret-approval'::bytea),now()+interval '10 minutes')", []any{challenge, session}},
			{"INSERT INTO mfa_consumptions (challenge_id,session_id) VALUES ($1,$2)", []any{challenge, session}},
			{`INSERT INTO change_plans (org_id,id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,
				typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
				SELECT $1,$2,$3,'human','planSecretSet','organization',$1,d,d,d,$4,'[]',1,1,1,'change','instant',1,'AwaitingApproval',now()+interval '10 minutes'
				FROM (SELECT sha256('r5-secret-approval'::bytea) AS d) digest`, []any{org, planID, actor, input}},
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

func testStageReplay(t *testing.T, ctx context.Context, store *Store, plan ports.PlanRef, stage ports.StagedValueRef, version ports.SecretVersionRef) {
	t.Helper()
	ctx = ports.WithRequestID(ctx, ports.RequestID(materialTestID(93)))
	save := func(mac ports.Digest) error {
		return store.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			got, err := store.StageSecretValue(ctx, tx, plan, func(intent ports.SecretStageIntent) (ports.SealedSecretStage, error) {
				if intent.Stage != stage || intent.Version != version {
					return ports.SealedSecretStage{}, errcode.SECRET001
				}
				if err := store.RecordRetiredSecretUse(ctx, tx, version.Purpose); err != nil {
					return ports.SealedSecretStage{}, err
				}
				return ports.SealedSecretStage{MAC: mac, Payload: ports.StorageCiphertext{KeyID: "test", Data: bytes.Repeat([]byte{1}, 64)}}, nil
			})
			if err == nil && got != stage {
				t.Fatalf("stage ref = %v", got)
			}
			return err
		})
	}
	requireOK(t, save(ports.Digest{1}))
	requireOK(t, save(ports.Digest{1}))
	wantError(t, save(ports.Digest{2}), errcode.SECRET001)
	assertRetiredSealAudit(t, ctx)

}

func assertRetiredSealAudit(t *testing.T, ctx context.Context) {
	t.Helper()
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	defer func() { _ = admin.Close(ctx) }()
	var warnings, total int
	err = admin.QueryRow(ctx, `SELECT count(*) FILTER (WHERE decision = 'warning'
		AND safe_fields = '{"purpose":"runtime","reason":"retired"}'::jsonb), count(*)
		FROM codename.installation_audit
		WHERE installation_id = $1 AND request_id = $2 AND action = 'secret.sealed-with-retired-key'`,
		postgresID(scopeA.Ref().InstallationID), postgresID(materialTestID(93))).Scan(&warnings, &total)
	requireOK(t, err)
	if warnings != 2 || total != warnings {
		t.Fatalf("retired seal audit = %d warnings in %d rows, want two committed attempts", warnings, total)
	}
}

func testStageUnavailable(t *testing.T, ctx context.Context, store *Store, plan ports.PlanRef) {
	t.Helper()
	err := store.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		_, err := store.StageSecretValue(ctx, tx, plan, func(ports.SecretStageIntent) (ports.SealedSecretStage, error) {
			return ports.SealedSecretStage{}, errcode.PLATFORM002
		})
		return err
	})
	wantError(t, err, errcode.PLATFORM002)
}

func checkClearedStage(ctx context.Context, tx *tenantTx, plan ports.PlanRef) error {
	planID := postgresID(ports.ID(plan))
	if _, err := tx.raw.Exec(ctx, "SELECT set_config('app.stage_plan_id', $1::uuid::text, true)", planID); err != nil {
		return err
	}
	var cleared bool
	err := tx.raw.QueryRow(ctx, "SELECT ciphertext IS NULL AND key_id IS NULL AND consumed_at IS NOT NULL FROM staged_secret_values WHERE plan_id = $1", planID).Scan(&cleared)
	if err == nil && !cleared {
		return errors.New("staged payload survived promotion")
	}
	return err
}
