package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
)

func openWorkFixture(t *testing.T) (context.Context, *Store) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	s, err := OpenWorker(ctx, fixtureDSN(t, Worker), scopeA.Ref().InstallationID, 2, time.Minute)
	requireOK(t, err)
	t.Cleanup(s.Close)
	return ctx, s
}

func operationFixture(t *testing.T, id byte, rollback bool) ports.DispatchNotice {
	t.Helper()
	ctx, api := openFixture(t, API)
	return createOperationFixture(t, ctx, api, id, rollback, true)
}

func createOperationFixture(t *testing.T, ctx context.Context, api *Store, id byte, rollback, publish bool) ports.DispatchNotice {
	t.Helper()
	org := scopeA.Ref().OrganizationID
	idOf := func(prefix byte) ports.ID { return ports.ID{0: prefix, 6: 0x40, 8: 0x80, 15: id} }
	n := ports.DispatchNotice{
		DispatchRef: ports.DispatchRef{OrganizationID: org, OutboxID: idOf(0x51)},
		OperationID: ports.OperationID(idOf(0x52)), TrustGeneration: 1,
	}
	abort := errors.New("fixture aborts the operation and outbox transaction")
	err := api.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		orgID, actor := postgresID(org), mustID(subjectA)
		q := sqlgen.New(tx)
		if err := q.SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: orgID, SubjectID: actor}); err != nil {
			return err
		}
		planID := postgresID(idOf(0x53))
		if _, err := tx.Exec(ctx, `
			INSERT INTO change_plans (org_id,id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,
				diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,
				risk_level,impact,change_count,phase,expires_at)
			SELECT $1,$2,$3,'human','work-fixture','organization',$1,d,d,d,'{}','[]',1,1,1,
				'change','instant',1,'Applied',clock_timestamp()+interval '2 minutes'
			FROM (SELECT sha256('fixture'::bytea) AS d) digest`, orgID, planID, actor); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO operations (org_id,id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,scope_kind,
				authority,authority_ref,trust_generation,policy_generation)
			VALUES ($1,$2,$3,sha256('fixture'::bytea),$4,'organization',$1,'work-fixture',
				'organization','managed',$4,1,1)`, orgID, postgresID(ports.ID(n.OperationID)), planID, actor); err != nil {
			return err
		}
		if publish {
			rows := tenantTx{queries: q, store: api, session: session{scope: scopeA}}
			if err := rows.Outbox().InsertNotice(ctx, n); err != nil {
				return err
			}
		}
		if rollback {
			return abort
		}
		return nil
	})
	if rollback {
		wantError(t, err, abort)
		return n
	}
	requireOK(t, err)
	return n
}

func fixtureStepKey(n ports.DispatchNotice) ports.StepKey {
	return ports.StepKey{
		OrganizationID: n.OrganizationID, OperationID: n.OperationID, Step: n.Step,
		TrustGeneration: n.TrustGeneration, HolderID: ports.ID{6: 0x40, 8: 0x80, 15: 0xf1},
	}
}

func insertFixtureStep(t *testing.T, ctx context.Context, worker *Store, n ports.DispatchNotice, node bool) {
	t.Helper()
	var target, agent ports.ID
	if node {
		target, agent = workID("00000000-0000-4000-8000-0000000000a5"), workID("00000000-0000-4000-8000-0000000000a6")
	}
	key := fixtureStepKey(n)
	digest := sha256.Sum256([]byte("step"))
	for range 2 {
		requireOK(t, worker.EnsureStep(ctx, key, digest, target, agent))
	}
	changed := digest
	changed[0] ^= 1
	wantError(t, worker.EnsureStep(ctx, key, changed, target, agent), errcode.WORK001)
	wantError(t, worker.EnsureStep(ctx, key, ports.Digest{}, target, agent), errcode.REQ006)
}

func wantError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func TestWorkStorePublishesAndFences(t *testing.T) {
	ctx, store := openWorkFixture(t)
	requireOK(t, store.HoldUnacknowledged(ctx, scopeA.Ref().OrganizationID))
	org, batch, err := store.NextDispatchBatch(ctx, time.Second)
	requireOK(t, err)
	if org != (ports.ID{}) || batch != nil {
		t.Fatal("dispatch fixture contains notices left by a previous test")
	}
	rolledBack := operationFixture(t, 1, true)
	_, err = store.Acquire(ctx, fixtureStepKey(rolledBack))
	wantError(t, err, errcode.AGENT003)
	org, batch, err = store.NextDispatchBatch(ctx, time.Second)
	requireOK(t, err)
	if org != (ports.ID{}) || batch != nil {
		t.Fatal("rolled-back transaction scheduled delivery")
	}

	n := operationFixture(t, 1, false)
	key := fixtureStepKey(n)
	_, err = store.Acquire(ctx, key)
	wantError(t, err, errcode.RES001)
	insertFixtureStep(t, ctx, store, n, false)
	_, err = OpenWorker(ctx, "", ports.ID{}, 1, DefaultLeaseTTL)
	wantError(t, err, ErrPoolConfiguration)
	_, _, err = store.NextDispatchBatch(ctx, 0)
	wantError(t, err, ErrTenantScope)
	org, batch, err = store.NextDispatchBatch(ctx, time.Second)
	requireOK(t, err)
	if org != n.OrganizationID || len(batch) != 1 || batch[0] != n.DispatchRef {
		t.Fatal("apply transaction did not leave a due notice")
	}

	checkDispatchTransaction(t, ctx, store, n)

	requireOK(t, store.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		fence, err := tx.StepLeases().Acquire(ctx, key)
		if err != nil {
			return err
		}
		if _, err := tx.StepLeases().Acquire(ctx, key); !errors.Is(err, ErrLeaseBusy) {
			return errors.New("concurrent acquisition was accepted")
		}
		renewed, err := tx.StepLeases().Renew(ctx, fence)
		if err != nil {
			return err
		}
		if _, err := tx.StepLeases().Renew(ctx, fence); !errors.Is(err, ErrFenceLost) {
			return errors.New("old expiration renewed")
		}
		receipt := ports.StepReceipt{WorkDigest: renewed.WorkDigest, Result: runtime.Receipt{Outcome: runtime.OutcomeObserved}}
		return tx.StepLeases().Complete(ctx, renewed, receipt)
	}))
	_, err = store.Acquire(ctx, key)
	wantError(t, err, ErrAlreadyDone)
	key.TrustGeneration++
	_, err = store.Acquire(ctx, key)
	wantError(t, err, errcode.AGENT003)
}

func checkDispatchTransaction(t *testing.T, ctx context.Context, store *Store, n ports.DispatchNotice) {
	t.Helper()
	var enqueueErr error
	binder := store.DispatchBinder(func(ctx context.Context, tx pgx.Tx, notice ports.DispatchNotice) error {
		if enqueueErr != nil {
			return enqueueErr
		}
		_, err := tx.Exec(ctx, "SELECT $1::uuid", postgresID(notice.OutboxID))
		return err
	})
	wantError(t, binder.WithDispatchTx(ctx, n.DispatchRef, nil), ErrTxCallback)
	bind := func(ctx context.Context, tx ports.DispatchTx) error {
		if err := tx.MarkPublished(ctx); !errors.Is(err, errDispatchOrder) {
			return errors.New("mark accepted before enqueue")
		}
		notice, err := tx.LockPending(ctx)
		if err != nil {
			return err
		}
		if notice == (ports.DispatchNotice{}) {
			return nil
		}
		if duplicate, err := tx.LockPending(ctx); err != nil || duplicate != notice {
			return errors.New("repeated lock changed notice")
		}
		if err := tx.Enqueue(ctx, ports.DispatchNotice{}); !errors.Is(err, errDispatchOrder) {
			return errors.New("unlocked notice accepted")
		}
		if err := tx.Enqueue(ctx, notice); err != nil {
			return err
		}
		return tx.MarkPublished(ctx)
	}
	enqueueErr = errcode.PLATFORM002
	wantError(t, binder.WithDispatchTx(ctx, n.DispatchRef, bind), enqueueErr)
	enqueueErr = nil
	requireOK(t, binder.WithDispatchTx(ctx, n.DispatchRef, bind))
	requireOK(t, binder.WithDispatchTx(ctx, n.DispatchRef, bind))
}

func signFixtureStep(t *testing.T, ctx context.Context, worker *Store, fence ports.LeaseFence, signedAt time.Time) {
	t.Helper()
	signFixtureStepAction(t, ctx, worker, fence, signedAt, "workload", "EnsureRevision")
}

func signFixtureStepAction(t *testing.T, ctx context.Context, worker *Store, fence ports.LeaseFence, signedAt time.Time, role, action string) {
	t.Helper()
	signFixtureStepWithTTL(t, ctx, worker, fence, signedAt, 30*time.Second, role, action)
}

func signFixtureStepWithTTL(t *testing.T, ctx context.Context, worker *Store, fence ports.LeaseFence,
	signedAt time.Time, ttl time.Duration, role, action string) {
	t.Helper()
	agent, target, resource := mustID("00000000-0000-4000-8000-0000000000a6"), mustID("00000000-0000-4000-8000-0000000000a5"), mustID("00000000-0000-4000-8000-0000000000a8")
	org, op := postgresID(fence.Key.OrganizationID), postgresID(ports.ID(fence.Key.OperationID))
	requireOK(t, worker.inWorkerTx(ctx, fence.Key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		_, err := tx.Exec(ctx, `INSERT INTO step_signing_intents (org_id,operation_id,step_no,sequence_no,attempt,target_id,
			agent_id,role,resource_id,resource_generation,resource_fence,work_digest,nonce,authorized_action,
			canonical_input,issued_at,expires_at,policy_generation,enrollment_generation,trust_generation,lease_fence)
			VALUES ($1,$2,$3,$4::integer,$4,$5,$6,$7,$8,1,1,$9,sha256(uuid_send($2)||int4send($4)),
			$10,'{}',$12::timestamptz,$13::timestamptz,1,1,1,$11)`,
			org, op, int32(fence.Key.Step), int32(fence.Attempt), target, agent, role, resource, fence.WorkDigest[:], action, int64(fence.Token), signedAt, signedAt.Add(ttl))
		return err
	}))
	_, signer := openFixture(t, Signer)
	requireOK(t, signer.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := sqlgen.New(tx).SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: org}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO signed_envelopes (org_id,operation_id,step_no,sequence_no,key_id,signature,signed_at)
			VALUES ($1,$2,$3,$4,'fixture-signing',decode(repeat('de',64),'hex'),$5)`, org, op, int32(fence.Key.Step), int32(fence.Attempt), signedAt)
		return err
	}))
}

func TestWorkStoreInboxAndAcknowledgementDeadline(t *testing.T) {
	if !t.Run("DefersFrameReceivedAfterTransactionStart", testReceiptAfterTransactionStart) {
		t.FailNow()
	}
	ctx, store := openWorkFixture(t)
	_, gateway := openFixture(t, Gateway)
	n := operationFixture(t, 2, false)
	key := fixtureStepKey(n)
	insertFixtureStep(t, ctx, store, n, true)
	fence, err := store.Acquire(ctx, key)
	requireOK(t, err)
	signFixtureStep(t, ctx, store, fence, time.Now())
	expectUnknown := false
	phase := "Completed"
	complete := func(ctx context.Context, tx ports.TenantTx, frame []byte) error {
		if expectUnknown {
			return errcode.AGENT003
		}
		return fixtureNodeReceipt(ctx, tx, fence, phase, frame)
	}
	wantError(t, gateway.InsertReceipt(ctx, n.OrganizationID, nil), ErrTenantScope)
	_, err = gateway.WithReceipt(ctx, scopeA, complete)
	wantError(t, err, ErrTenantScope)
	_, err = store.WithReceipt(ctx, scopeA, nil)
	wantError(t, err, ErrTxCallback)
	if ok, err := store.WithReceipt(ctx, scopeA, complete); ok || err != nil {
		t.Fatalf("empty inbox ok=%v err=%v", ok, err)
	}
	_, api := openFixture(t, API)
	receiptDenials := func() (count int) {
		t.Helper()
		requireOK(t, api.InTenantTx(ctx, scopeA, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
			return tx.(*tenantTx).raw.QueryRow(ctx,
				`SELECT count(*) FROM audit_events WHERE org_id = $1 AND action = 'agent.receipt'
				 AND result = 'denied' AND safe_fields->>'code' = 'E-AGENT-003'`, n.OrganizationID).Scan(&count)
		}))
		return count
	}
	denialsBefore := receiptDenials()
	requireOK(t, gateway.InsertReceipt(ctx, n.OrganizationID, []byte("constraint fixture")))
	processed, err := store.WithReceipt(ctx, scopeA, complete)
	requireOK(t, err)
	if !processed || receiptDenials() != denialsBefore+1 {
		t.Fatal("constraint rejection did not retire the frame with a denial audit")
	}
	requireOK(t, store.inWorkerTx(ctx, n.OrganizationID, func(raw pgx.Tx, _ *sqlgen.Queries) error {
		var pending, persisted int
		err := raw.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM receipt_inbox WHERE org_id = $1 AND processed_at IS NULL),
			(SELECT count(*) FROM work_receipts WHERE org_id = $1 AND operation_id = $2)`,
			n.OrganizationID, n.OperationID).Scan(&pending, &persisted)
		if err == nil && (pending != 0 || persisted != 0) {
			t.Errorf("constraint rejection left %d pending and %d persisted", pending, persisted)
		}
		return err
	}))
	requireOK(t, gateway.InsertReceipt(ctx, n.OrganizationID, []byte("fixture report")))
	_, err = store.WithReceipt(ctx, scopeA, func(context.Context, ports.TenantTx, []byte) error { return errcode.PLATFORM002 })
	wantError(t, err, errcode.PLATFORM002)
	processed, err = store.WithReceipt(ctx, scopeA, complete)
	requireOK(t, err)
	if !processed {
		t.Fatal("verified frame disappeared")
	}
	_, err = store.Acquire(ctx, key)
	wantError(t, err, ErrAlreadyDone)
	for _, invalid := range []bool{false, true} {
		expectUnknown = invalid
		requireOK(t, gateway.InsertReceipt(ctx, n.OrganizationID, []byte("fixture report")))
		processed, err := store.WithReceipt(ctx, scopeA, complete)
		requireOK(t, err)
		if !processed {
			t.Fatal("duplicate or rejected frame was not handled")
		}
	}

	_, err = gateway.PruneReceiptInbox(ctx, n.OrganizationID)
	wantError(t, err, ErrTenantScope)
	removed, err := store.PruneReceiptInbox(ctx, n.OrganizationID)
	requireOK(t, err)
	if removed != 0 {
		t.Fatalf("pruned %d fresh receipt frames", removed)
	}

	t.Run("ConfirmsHeldResult", testHeldResultConfirmation)
}

func testHeldResultConfirmation(t *testing.T) {
	ctx, store := openWorkFixture(t)
	_, api := openFixture(t, API)
	n := operationFixture(t, 3, false)
	insertFixtureStep(t, ctx, store, n, true)
	fence, err := store.Acquire(ctx, fixtureStepKey(n))
	requireOK(t, err)
	signFixtureStepWithTTL(t, ctx, store, fence, time.Now().Add(-time.Minute-time.Second), 25*time.Second, "workload", "EnsureRevision")
	requireOK(t, store.inWorkerTx(ctx, n.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		_, err := tx.Exec(ctx, `UPDATE operation_steps SET lease_expires_at = clock_timestamp() - interval '1 second'
			WHERE org_id = $1 AND operation_id = $2 AND step_no = 0`, postgresID(n.OrganizationID), postgresID(ports.ID(n.OperationID)))
		return err
	}))
	phase := "Accepted"
	requireOK(t, store.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		return fixtureNodeReceipt(ctx, tx, fence, phase, []byte("replayed Accepted"))
	}))
	requireOK(t, store.HoldUnacknowledged(ctx, n.OrganizationID))
	requireOK(t, api.InTenantTx(ctx, scopeA, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		operation, err := tx.Operations().Get(ctx, n.OperationID)
		if err == nil && (operation.Status.Phase != model.OperationHeld || operation.Status.Reason != model.ReasonResultUnknown) {
			t.Errorf("a missing completion after Accepted left operation status %+v", operation.Status)
		}
		return err
	}))
	_, err = store.Acquire(ctx, fixtureStepKey(n))
	wantError(t, err, errcode.WORK002)
	for _, reportPhase := range []string{"Accepted", "ResultUnknown", "Completed", "Completed"} {
		phase = reportPhase
		requireOK(t, store.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			return fixtureNodeReceipt(ctx, tx, fence, phase, []byte("replayed "+phase))
		}))
		if phase != "Completed" {
			_, err := store.Acquire(ctx, fixtureStepKey(n))
			wantError(t, err, errcode.WORK002)
		}
	}
	_, err = store.Acquire(ctx, fixtureStepKey(n))
	wantError(t, err, ErrAlreadyDone)

	requireOK(t, api.InTenantTx(ctx, scopeA, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		var phase string
		var confirmations int
		err := tx.(*tenantTx).raw.QueryRow(ctx, `
SELECT o.phase::text, (SELECT count(*) FROM audit_events a
    WHERE (a.org_id,a.operation_id)=(o.org_id,o.id) AND a.action='operation.result-confirmed')
FROM operations o WHERE (o.org_id,o.id)=($1,$2)`,
			postgresID(n.OrganizationID), postgresID(ports.ID(n.OperationID))).Scan(&phase, &confirmations)
		if err == nil && (phase != "Prepare" || confirmations != 1) {
			t.Errorf("phase=%s, result confirmations=%d; want Prepare and 1", phase, confirmations)
		}
		return err
	}))
}

func TestLateRejectedReceiptMatchesOnTimeSettlement(t *testing.T) {
	for _, test := range []struct {
		name    string
		fixture byte
		age     time.Duration
	}{{"OnTime", 49, 0}, {"AfterHold", 50, 2 * time.Minute}} {
		t.Run(test.name, func(t *testing.T) {
			ctx, worker := openWorkFixture(t)
			_, api := openFixture(t, API)
			n := operationFixture(t, test.fixture, false)
			insertFixtureStep(t, ctx, worker, n, true)
			fence, err := worker.Acquire(ctx, fixtureStepKey(n))
			requireOK(t, err)
			signFixtureStep(t, ctx, worker, fence, time.Now().Add(-test.age))
			requireOK(t, worker.HoldUnacknowledged(ctx, n.OrganizationID))
			requireOK(t, worker.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
				return fixtureNodeReceipt(ctx, tx, fence, "Rejected", []byte("verified rejection"))
			}))
			requireOK(t, api.InTenantTx(ctx, scopeA, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
				result, err := tx.Operations().Get(ctx, n.OperationID)
				if err == nil && result.Status.Phase != model.OperationFailed {
					t.Errorf("the signed rejection settled as %s, want Failed", result.Status.Phase)
				}
				return err
			}))
		})
	}
}

func TestHeldRetrySettlesCompletionStoredDuringHistoryLock(t *testing.T) {
	ctx, worker := openWorkFixture(t)
	n := operationFixture(t, 46, false)
	insertFixtureStep(t, ctx, worker, n, true)
	fence, err := worker.Acquire(ctx, fixtureStepKey(n))
	requireOK(t, err)
	signFixtureStep(t, ctx, worker, fence, time.Now().Add(-2*time.Minute))
	requireOK(t, worker.HoldUnacknowledged(ctx, n.OrganizationID))
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	defer func() { _ = admin.Close(context.WithoutCancel(ctx)) }()
	installation := scopeA.Ref().InstallationID
	defer clearFixtureHistoryLock(ctx, admin, installation)
	_, err = admin.Exec(ctx, "UPDATE codename.installations SET issuance_locked=true,issuance_lock_reason='cp-history-regressed' WHERE id=$1", installation)
	requireOK(t, err)
	requireOK(t, worker.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		return fixtureNodeReceipt(ctx, tx, fence, "Completed", []byte("completion reported while issuance is locked"))
	}))
	clearFixtureHistoryLock(ctx, admin, installation)
	retry := heldRetryBinding{Attempt: 1, WorkDigest: fence.WorkDigest,
		Agent: workID("00000000-0000-4000-8000-0000000000a6"), Target: workID("00000000-0000-4000-8000-0000000000a5")}
	requireOK(t, worker.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		db := tx.(*tenantTx)
		step, err := db.queries.LockStep(ctx, stepParams(fence.Key))
		if err != nil {
			return err
		}
		if step.CompletedAt.Valid {
			t.Fatal("reports-only completion settled the locked operation")
		}
		completed, err := db.settleStoredHeldCompletion(ctx, fence.Key, retry)
		if err == nil && !completed {
			t.Fatal("stored completion did not settle the reviewed retry before another lease")
		}
		return err
	}))
	_, err = worker.Acquire(ctx, fence.Key)
	wantError(t, err, ErrAlreadyDone)
}

func TestHistoryUnlockReconcilesStoredHeldReceipts(t *testing.T) {
	for index, report := range []struct{ Phase, Expected string }{{"Completed", "Prepare"}, {"Rejected", "Failed"}} {
		t.Run(report.Phase, func(t *testing.T) {
			testReconcileStoredHeldReceipt(t, 47+byte(index), report.Phase, report.Expected)
		})
	}
}

func testReconcileStoredHeldReceipt(t *testing.T, fixture byte, receiptPhase, expected string) {
	t.Helper()
	ctx, worker := openWorkFixture(t)
	n := operationFixture(t, fixture, false)
	insertFixtureStep(t, ctx, worker, n, true)
	fence, err := worker.Acquire(ctx, fixtureStepKey(n))
	requireOK(t, err)
	signFixtureStep(t, ctx, worker, fence, time.Now().Add(-2*time.Minute))
	requireOK(t, worker.HoldUnacknowledged(ctx, n.OrganizationID))
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	defer func() { _ = admin.Close(context.WithoutCancel(ctx)) }()
	installation := scopeA.Ref().InstallationID
	defer clearFixtureHistoryLock(ctx, admin, installation)
	_, err = admin.Exec(ctx, "UPDATE codename.installations SET issuance_locked=true,issuance_lock_reason='cp-history-regressed' WHERE id=$1", installation)
	requireOK(t, err)
	requireOK(t, worker.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		return fixtureNodeReceipt(ctx, tx, fence, receiptPhase, []byte("verified report stored during history lock"))
	}))
	principal, err := model.NewSubject(model.SubjectID(installation), model.SubjectSystem)
	requireOK(t, err)
	scope, err := model.NewTenantScope(principal, work.ScopeOrganization, model.ScopeRef{InstallationID: installation, OrganizationID: n.OrganizationID})
	requireOK(t, err)
	assertHeldReconciliation(t, ctx, admin, n.OperationID, "Held", 0, 1)
	requireOK(t, worker.ReconcileHeldReceipts(ctx, scope))
	assertHeldReconciliation(t, ctx, admin, n.OperationID, "Held", 0, 1)
	clearFixtureHistoryLock(ctx, admin, installation)
	for range 2 {
		requireOK(t, worker.ReconcileHeldReceipts(ctx, scope))
		assertHeldReconciliation(t, ctx, admin, n.OperationID, expected, 1, 1)
	}
}

func assertHeldReconciliation(t *testing.T, ctx context.Context, conn *pgx.Conn, operation model.OperationID, phase string, audits, intents int) {
	t.Helper()
	var gotPhase string
	var gotAudits, gotIntents int
	requireOK(t, conn.QueryRow(ctx, `SELECT o.phase::text,
    (SELECT count(*) FROM codename.audit_events a WHERE (a.org_id,a.operation_id)=(o.org_id,o.id) AND a.action='operation.result-confirmed'),
    (SELECT count(*) FROM codename.step_signing_intents i WHERE (i.org_id,i.operation_id)=(o.org_id,o.id))
FROM codename.operations o WHERE o.id=$1`, work.ID(operation)).Scan(&gotPhase, &gotAudits, &gotIntents))
	if gotPhase != phase || gotAudits != audits || gotIntents != intents {
		t.Fatalf("recorded receipt reconciliation = (%s, %d audits, %d intents), want (%s, %d audits, %d intents)",
			gotPhase, gotAudits, gotIntents, phase, audits, intents)
	}
}

func TestHeldIntentRequiresJournalProofAfterExpiry(t *testing.T) {
	ctx, worker := openWorkFixture(t)
	_, api := openFixture(t, API)
	_, signer := openFixture(t, Signer)
	n := operationFixture(t, 44, false)
	insertFixtureStep(t, ctx, worker, n, true)
	fence, err := worker.Acquire(ctx, fixtureStepKey(n))
	requireOK(t, err)
	signFixtureStep(t, ctx, worker, fence, time.Now().Add(-2*time.Minute))
	review := func() (deploymentHold, error) {
		var hold deploymentHold
		err := api.InTenantTx(ctx, scopeA, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
			var err error
			hold, err = tx.(*tenantTx).reviewUnknownEffect(ctx, n.OperationID, deploy.Skip)
			return err
		})
		return hold, err
	}
	agent, session := workID("00000000-0000-4000-8000-0000000000a6"), workID("00000000-0000-4000-8000-0000000000c2")
	proof := func(counterDelta int64) error {
		return signer.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if err := sqlgen.New(tx).SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: postgresID(n.OrganizationID)}); err != nil {
				return err
			}
			var counter int64
			if err := tx.QueryRow(ctx, "SELECT counter::bigint FROM agent_progress_checkpoints WHERE (org_id,agent_id)=($1,$2)", n.OrganizationID, agent).Scan(&counter); err != nil {
				return err
			}
			ledger := &AgentTx{tx: tx, scope: AgentScope{Org: n.OrganizationID, Agent: agent}}
			return ledger.RecordJournalProof(ctx, session, 1, 1, uint64(counter+counterDelta))
		})
	}
	_, err = review()
	wantError(t, err, errcode.REQ006)
	wantError(t, proof(1), errcode.AGENT003)
	_, err = review()
	wantError(t, err, errcode.REQ006)
	requireOK(t, proof(0))
	hold, err := review()
	requireOK(t, err)
	if hold.Evidence == (work.Digest{}) || !strings.Contains(hold.Review, "미수락 입증") {
		t.Fatalf("review did not include the proved absence: %+v", hold)
	}
	requireOK(t, worker.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		return fixtureNodeReceipt(ctx, tx, fence, "Accepted", []byte("received after proof"))
	}))
	_, err = review()
	wantError(t, err, errcode.REQ006)
	verifyFencedHeldIntent(t, ctx, api, n, agent)
}

func verifyFencedHeldIntent(t *testing.T, ctx context.Context, api *Store, n ports.DispatchNotice, agent work.ID) {
	t.Helper()
	rollback := errors.New("restore fixture enrollment")
	err := api.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		db := tx.(*tenantTx)
		_, err := db.raw.Exec(ctx, "UPDATE agents SET revoked_at=now() WHERE (org_id,id)=($1,$2)", n.OrganizationID, agent)
		if err != nil {
			return err
		}
		for _, outcome := range []deploy.Resolution{deploy.Skip, deploy.Rollback} {
			review, err := db.reviewUnknownEffect(ctx, n.OperationID, outcome)
			if err != nil {
				return err
			}
			if !strings.Contains(review.Review, "쓰기 주체 차단") {
				t.Fatal("review did not identify revoked identity as fenced")
			}
		}
		_, err = db.reviewUnknownEffect(ctx, n.OperationID, deploy.Retry)
		wantError(t, err, errcode.REQ006)
		return rollback
	})
	wantError(t, err, rollback)
}

func TestPreviousCompletedReceiptSettlesCurrentAttempt(t *testing.T) {
	ctx, worker := openWorkFixture(t)
	_, gateway := openFixture(t, Gateway)
	_, api := openFixture(t, API)
	n := operationFixture(t, 45, false)
	insertFixtureStep(t, ctx, worker, n, true)
	first, err := worker.Acquire(ctx, fixtureStepKey(n))
	requireOK(t, err)
	signFixtureStep(t, ctx, worker, first, time.Now().Add(-2*time.Minute))
	next := first
	next.Attempt++
	next.Token++
	requireOK(t, worker.inWorkerTx(ctx, n.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		_, err := tx.Exec(ctx, `UPDATE operation_steps SET attempt=2,lease_fence=2
WHERE (org_id,operation_id,step_no)=($1,$2,$3)`, n.OrganizationID, work.ID(n.OperationID), int32(first.Key.Step))
		return err
	}))
	signFixtureStep(t, ctx, worker, next, time.Now())
	apply := func(fence ports.LeaseFence, phase string) error {
		return worker.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			return fixtureNodeReceipt(ctx, tx, fence, phase, []byte(phase))
		})
	}
	requireOK(t, apply(first, "Completed"))
	for _, phase := range []string{"Rejected", "ResultUnknown", "Completed"} {
		requireOK(t, apply(first, phase))
	}
	requireOK(t, worker.inWorkerTx(ctx, n.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		return settleStep(ctx, q, next.Key, sqlgen.OperationPhaseSucceeded, "")
	}))
	requireOK(t, apply(first, "Accepted"))
	requireOK(t, gateway.InsertReceipt(ctx, n.OrganizationID, []byte("duplicate completion")))
	processed, err := worker.WithReceipt(ctx, scopeA, func(ctx context.Context, tx ports.TenantTx, frame []byte) error {
		return fixtureNodeReceipt(ctx, tx, next, "Completed", frame)
	})
	requireOK(t, err)
	if !processed {
		t.Fatal("invalid second completion stayed in the inbox")
	}
	processed, err = worker.WithReceipt(ctx, scopeA, func(context.Context, ports.TenantTx, []byte) error {
		t.Fatal("invalid second completion was delivered again")
		return nil
	})
	requireOK(t, err)
	if processed {
		t.Fatal("processed an empty receipt inbox")
	}
	_, signer := openFixture(t, Signer)
	err = signer.InSigningStep(ctx, scopeA.Ref().InstallationID, next.Key, func(tx *SigningStepTx) error {
		_, err := tx.IntentRole(ctx)
		return err
	})
	wantError(t, err, ErrNotFound)
	requireOK(t, api.InTenantTx(ctx, scopeA, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		var settled bool
		var completed, receipts, confirmations, denials int
		err := tx.(*tenantTx).raw.QueryRow(ctx, `
SELECT s.completed_at IS NOT NULL AND s.attempt=2 AND s.lease_holder IS NULL AND o.phase='Succeeded',
    (SELECT count(*) FROM work_receipts r WHERE (r.org_id,r.operation_id,r.step_no)=(s.org_id,s.operation_id,s.step_no) AND phase='Completed'),
    (SELECT count(*) FROM work_receipts r WHERE (r.org_id,r.operation_id,r.step_no)=(s.org_id,s.operation_id,s.step_no)),
    (SELECT count(*) FROM audit_events a WHERE (a.org_id,a.operation_id)=(s.org_id,s.operation_id) AND a.action='operation.result-confirmed'
        AND a.safe_fields->>'receipt_attempt'='1' AND a.safe_fields->>'settled_attempt'='2'),
    (SELECT count(*) FROM audit_events a WHERE a.org_id=s.org_id AND a.action='agent.receipt' AND a.result='denied'
        AND a.occurred_at >= s.completed_at)
FROM operation_steps s JOIN operations o ON (o.org_id,o.id)=(s.org_id,s.operation_id)
WHERE (s.org_id,s.operation_id,s.step_no)=($1,$2,$3)`,
			n.OrganizationID, work.ID(n.OperationID), int32(first.Key.Step)).Scan(&settled, &completed, &receipts, &confirmations, &denials)
		if err == nil && (!settled || completed != 1 || receipts != 4 || confirmations != 1 || denials != 1) {
			t.Fatalf("settled=%t completed=%d receipts=%d confirmations=%d denials=%d", settled, completed, receipts, confirmations, denials)
		}
		return err
	}))
}

func fixtureNodeReceipt(ctx context.Context, tx ports.TenantTx, fence ports.LeaseFence, phase string, frame []byte) error {
	report := ports.VerifiedReport{Session: ports.AgentSessionRef{
		AgentID: workID("00000000-0000-4000-8000-0000000000a6"), SessionID: workID("00000000-0000-4000-8000-0000000000c2"),
		TrustGeneration: 1, EnrollmentGeneration: 1,
	}, Sequence: 1, Digest: sha256.Sum256(frame)}
	receipt := ports.StepReceipt{WorkDigest: fence.WorkDigest, Result: runtime.Receipt{Outcome: runtime.OutcomeObserved}}
	switch phase {
	case "Accepted":
		receipt.Result.Outcome = 0
	case "ResultUnknown":
		receipt.Result.Outcome = runtime.OutcomeUnknown
	case "Rejected":
		receipt.Result.Outcome = runtime.OutcomeRejected
	}
	receipt.Result.Resource.ID = workID("00000000-0000-4000-8000-0000000000a8")
	if string(frame) == "constraint fixture" {
		receipt.Result.Code = "fixture"
	}
	receipt.Result.Resource.Generation, receipt.Result.Resource.Fence = 1, 1
	return tx.(*tenantTx).RecordNodeReceipt(ctx, fence, receipt, report, workID("00000000-0000-4000-8000-0000000000a5"),
		phase, uint64(fence.Attempt), 7, "fixture-key", frame, make([]byte, 64))
}

func testReceiptAfterTransactionStart(t *testing.T) {
	ctx, store := openWorkFixture(t)
	_, gateway := openFixture(t, Gateway)
	org := scopeA.Ref().OrganizationID
	frame := []byte("receipt received after worker transaction start")

	requireOK(t, store.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		// The gateway commits on a separate connection after this transaction starts.
		requireOK(t, gateway.InsertReceipt(ctx, org, frame))
		scoped := tx.(*tenantTx)
		var receivedAfterStart bool
		requireOK(t, scoped.raw.QueryRow(ctx, `SELECT received_at > now() FROM receipt_inbox
			WHERE org_id = $1 AND frame = $2`, postgresID(org), frame).Scan(&receivedAfterStart))
		if !receivedAfterStart {
			t.Fatal("fixture receipt did not arrive after the worker transaction started")
		}
		row, err := scoped.queries.LockReceiptFrame(ctx, postgresID(org))
		if err == nil {
			_, markErr := scoped.queries.MarkReceiptProcessed(ctx, sqlgen.MarkReceiptProcessedParams{
				OrgID: postgresID(org), InboxID: row.ID,
			})
			t.Fatalf("claimed receipt received after transaction start, marking it returned %v", markErr)
		}
		wantError(t, err, pgx.ErrNoRows)
		return nil
	}))

	calls := 0
	process := func(_ context.Context, _ ports.TenantTx, got []byte) error {
		calls++
		if string(got) != string(frame) {
			t.Fatalf("inbox frame = %q, want %q", got, frame)
		}
		return nil
	}
	processed, err := store.WithReceipt(ctx, scopeA, process)
	requireOK(t, err)
	if !processed || calls != 1 {
		t.Fatalf("next transaction processed = %t, callback calls = %d", processed, calls)
	}
	processed, err = store.WithReceipt(ctx, scopeA, process)
	requireOK(t, err)
	if processed || calls != 1 {
		t.Fatalf("retired receipt processed again = %t, callback calls = %d", processed, calls)
	}
}

func TestWorkStoreUnknownEffect(t *testing.T) {
	ctx, store := openWorkFixture(t)
	n := operationFixture(t, 4, false)
	insertFixtureStep(t, ctx, store, n, false)
	key := fixtureStepKey(n)
	fence, err := store.Acquire(ctx, key)
	requireOK(t, err)
	fence, err = store.Renew(ctx, fence)
	requireOK(t, err)
	receipt := ports.StepReceipt{WorkDigest: fence.WorkDigest, Result: runtime.Receipt{Outcome: runtime.OutcomeUnknown}}
	wrong := receipt
	wrong.WorkDigest[0] ^= 1
	wantError(t, store.Complete(ctx, fence, wrong), ErrFenceLost)
	requireOK(t, store.Complete(ctx, fence, receipt))
	_, err = store.Acquire(ctx, key)
	wantError(t, err, errcode.WORK002)
}

func TestCancelledNodeStepWaitsOnlyForUnconfirmedEffect(t *testing.T) {
	ctx, worker := openWorkFixture(t)
	_, api := openFixture(t, API)
	for i, tc := range []struct {
		name             string
		age              time.Duration
		report           string
		want             sqlgen.OperationPhase
		finished         bool
		proofAfterExpiry time.Duration
	}{
		{"unsigned", 0, "", sqlgen.OperationPhaseCancelled, true, 0},
		{"before quiescence", 63 * time.Second, "ResultUnknown", sqlgen.OperationPhaseCancelling, false, 0},
		{"after quiescence", 67 * time.Second, "ResultUnknown", sqlgen.OperationPhaseHeld, false, 0},
		{"completed", time.Second, "Completed", sqlgen.OperationPhasePartiallyApplied, true, 0},
		{"rejected", time.Second, "Rejected", sqlgen.OperationPhaseCancelled, true, 0},
		{"proof before expiry grace", 2 * time.Minute, "", sqlgen.OperationPhaseHeld, false, 5*time.Second - time.Microsecond},
		{"proof after expiry grace", 2 * time.Minute, "", sqlgen.OperationPhaseCancelled, true, 5*time.Second + time.Microsecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := createOperationFixture(t, ctx, api, byte(171+i), false, false)
			insertFixtureStep(t, ctx, worker, n, true)
			fence, err := worker.Acquire(ctx, fixtureStepKey(n))
			requireOK(t, err)
			if tc.age != 0 {
				var now time.Time
				requireOK(t, worker.pool.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now))
				issued := now.Add(-tc.age)
				signFixtureStep(t, ctx, worker, fence, issued)
				if tc.proofAfterExpiry != 0 {
					setHeldFixtureJournalProof(t, ctx, issued.Add(30*time.Second+tc.proofAfterExpiry))
				}
			}
			op := postgresID(work.ID(n.OperationID))
			requireOK(t, api.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
				return tx.(*tenantTx).requestCancellation(ctx, work.ID(n.OperationID))
			}))
			if tc.report != "" {
				requireOK(t, worker.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
					return fixtureNodeReceipt(ctx, tx, fence, tc.report, []byte(tc.name))
				}))
			}
			requireOK(t, worker.HoldUnacknowledged(ctx, n.OrganizationID))
			requireOK(t, api.InTenantTx(ctx, scopeA, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
				var phase sqlgen.OperationPhase
				var finished bool
				err := tx.(*tenantTx).raw.QueryRow(ctx, "SELECT phase,finished_at IS NOT NULL FROM operations WHERE (org_id,id)=($1,$2)",
					postgresID(n.OrganizationID), op).Scan(&phase, &finished)
				if err == nil && (phase != tc.want || finished != tc.finished) {
					t.Errorf("phase = %s, finished = %t, want %s/%t", phase, finished, tc.want, tc.finished)
				}
				return err
			}))
		})
	}
}
