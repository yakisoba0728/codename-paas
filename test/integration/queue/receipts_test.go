//go:build integration

package queue_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type receiptClaims struct {
	Fence            ports.LeaseFence
	Session          ports.AgentSessionRef
	Resource         work.ResourceRef
	Sequence         uint64
	TargetID         ports.ID
	EnvelopeSequence uint64
}

type signedFrame struct {
	Claims    json.RawMessage
	Signature []byte
}

type nodeVerifier struct{ key ed25519.PublicKey }

func signingInput(claims []byte) []byte {
	return append([]byte("codename.agent.v1/work-receipt/1\x00"), claims...)
}

func (v nodeVerifier) VerifyReceipt(_ context.Context, org ports.ID, data []byte) (operations.VerifiedReceipt, error) {
	var frame signedFrame
	var claims receiptClaims
	if json.Unmarshal(data, &frame) != nil || !ed25519.Verify(v.key, signingInput(frame.Claims), frame.Signature) ||
		json.Unmarshal(frame.Claims, &claims) != nil || claims.Fence.Key.OrganizationID != org ||
		claims.Session.AgentID != agent {
		return operations.VerifiedReceipt{}, errcode.AGENT003
	}
	return operations.VerifiedReceipt{
		Fence: claims.Fence,
		Receipt: ports.StepReceipt{WorkDigest: claims.Fence.WorkDigest,
			Result: runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: claims.Resource}},
		Report: ports.VerifiedReport{Session: claims.Session, Sequence: claims.Sequence, Digest: sha256.Sum256(frame.Claims)},
		Phase:  "Completed", TargetID: claims.TargetID, EnvelopeSequence: claims.EnvelopeSequence, Counter: 7, KeyID: "fixture-node", SigningBytes: signingInput(frame.Claims), Signature: frame.Signature,
	}, nil
}

type unavailableVerifier struct{}

func (unavailableVerifier) VerifyReceipt(context.Context, ports.ID, []byte) (operations.VerifiedReceipt, error) {
	return operations.VerifiedReceipt{}, errcode.PLATFORM002
}

func encodeFrame(t *testing.T, claims receiptClaims, private ed25519.PrivateKey) signedFrame {
	t.Helper()
	raw, err := json.Marshal(claims)
	must(t, err)
	return signedFrame{Claims: raw, Signature: ed25519.Sign(private, signingInput(raw))}
}

func (f *fixture) signedIntent(t *testing.T, fence ports.LeaseFence) {
	t.Helper()
	org, op := fence.Key.OrganizationID.String(), ports.ID(fence.Key.OperationID).String()
	exec(t, f.ctx, f.admin, `INSERT INTO step_signing_intents (org_id,operation_id,step_no,sequence_no,attempt,target_id,
		agent_id,role,resource_id,resource_generation,resource_fence,work_digest,nonce,authorized_action,
		canonical_input,issued_at,expires_at,policy_generation,enrollment_generation,trust_generation,lease_fence)
		VALUES ($1,$2,0,1,$3,$4,$5,'workload',$6,1,1,$7,sha256($2::uuid::text::bytea),
		        'EnsureRevision','{}',now(),now()+interval '30 seconds',1,1,1,$8)`,
		org, op, int32(fence.Attempt), target.String(), agent.String(), resource.String(), fence.WorkDigest[:], int64(fence.Token))
	exec(t, f.ctx, f.admin, `INSERT INTO signed_envelopes (org_id, operation_id, step_no, sequence_no, key_id, signature)
		VALUES ($1,$2,0,1,'fixture-signer', decode(repeat('01',64),'hex'))`, org, op)
}

func (f *fixture) receipts(t *testing.T) {
	f.checkACL(t)
	n := f.newOperation(t, 10, 1, true)
	fence, err := f.worker.Acquire(f.ctx, key(n, holderA))
	must(t, err)
	f.signedIntent(t, fence)
	expect(t, f.worker.Complete(f.ctx, fence, result(fence, runtime.OutcomeObserved)), postgres.ErrFenceLost)
	pub, private, err := ed25519.GenerateKey(nil)
	must(t, err)
	_, attacker, err := ed25519.GenerateKey(nil)
	must(t, err)
	claims := receiptClaims{
		Fence: fence, Session: ports.AgentSessionRef{AgentID: agent, SessionID: session, TrustGeneration: 1, EnrollmentGeneration: 1},
		Resource: work.ResourceRef{ID: resource, Generation: 1, Fence: 1}, Sequence: 1, TargetID: target, EnvelopeSequence: 1,
	}
	claims.Fence.Key.HolderID = ports.ID{}
	claims.Fence.ExpiresAt = time.Time{}
	valid := encodeFrame(t, claims, private)
	forged := encodeFrame(t, claims, attacker)
	bad := claims
	bad.Resource.Generation++
	tampered := encodeFrame(t, bad, private)
	tampered.Signature = valid.Signature
	bad = claims
	bad.Fence.Token++
	stale := encodeFrame(t, bad, private)
	bad = claims
	bad.Session.SessionID = holderB
	otherSession := encodeFrame(t, bad, private)
	push := func(frame signedFrame) {
		t.Helper()
		payload, err := json.Marshal(frame)
		must(t, err)
		must(t, f.gateway.InsertReceipt(f.ctx, orgA, payload))
	}
	process := func(p operations.ReceiptProcessor, wantErr error) {
		t.Helper()
		processed, err := p.Process(f.ctx, tenant(t, orgA))
		expect(t, err, wantErr)
		if processed != (wantErr == nil) {
			t.Fatal("unexpected receipt processing disposition")
		}
	}
	processor := operations.ReceiptProcessor{Inbox: f.worker, Verifier: nodeVerifier{pub}}
	for _, frame := range []signedFrame{forged, tampered, stale, otherSession} {
		push(frame)
		process(processor, nil)
		if completed, _ := f.state(t, n); completed {
			t.Fatal("invalid receipt advanced work")
		}
	}
	push(valid)
	process(operations.ReceiptProcessor{Inbox: f.worker, Verifier: unavailableVerifier{}}, errcode.PLATFORM002)
	if completed, _ := f.state(t, n); completed {
		t.Fatal("failed verification advanced work")
	}
	process(processor, nil)
	if completed, _ := f.state(t, n); !completed {
		t.Fatal("valid receipt failed to advance work")
	}
	push(valid)
	process(processor, nil)
	var stored, handled, denied int
	must(t, f.admin.QueryRow(f.ctx, "SELECT count(*) FROM work_receipts WHERE operation_id=$1 AND report_signature=$2",
		ports.ID(n.OperationID).String(), valid.Signature).Scan(&stored))
	must(t, f.admin.QueryRow(f.ctx, "SELECT count(*) FROM receipt_inbox WHERE processed_at IS NOT NULL").Scan(&handled))
	must(t, f.admin.QueryRow(f.ctx, "SELECT count(*) FROM audit_events WHERE action='agent.receipt' AND result='denied'").Scan(&denied))
	if stored != 1 || handled != 6 || denied != 4 {
		t.Fatalf("persisted receipts=%d handled inbox frames=%d audited rejections=%d", stored, handled, denied)
	}
	f.pruneInbox(t, n.OperationID, pub)
	n = f.newOperation(t, 11, 1, true)
	fence, err = f.worker.Acquire(f.ctx, key(n, holderA))
	must(t, err)
	f.signedIntent(t, fence)
	waitUntil(t, 3*time.Second, func() bool { return time.Now().After(fence.ExpiresAt) })
	_, err = f.worker.Acquire(f.ctx, key(n, holderB))
	expect(t, err, errcode.WORK002)
	if done, phase := f.state(t, n); done || phase != "Held" || f.fence(t, n) != 1 {
		t.Fatalf("issued effect was not held after lease loss: done=%v phase=%s fence=%d", done, phase, f.fence(t, n))
	}

	n = f.newOperation(t, 12, 1, true)
	must(t, f.accept(t, n, nil))
	fence, err = f.worker.Acquire(f.ctx, key(n, holderA))
	must(t, err)
	f.signedIntent(t, fence)
	exec(t, f.ctx, f.admin, "UPDATE signed_envelopes SET signed_at=clock_timestamp()-interval '61 seconds' WHERE operation_id=$1",
		ports.ID(n.OperationID).String())
	must(t, f.worker.HoldUnacknowledged(f.ctx, n.OrganizationID))
	if done, phase := f.state(t, n); done || phase != "Held" {
		t.Fatalf("unacknowledged step after deadline: done=%v phase=%s", done, phase)
	}
	expect(t, f.dispatcher.Dispatch(f.ctx, n.DispatchRef), nil)
	startConsumer(t, f.ctx, f.dispatcher, func(ctx context.Context, got ports.DispatchNotice) error {
		return f.complete(ctx, got, holderB)
	})
	f.waitState(t, n, "completed", 1)
}

func (f *fixture) pruneInbox(t *testing.T, op ports.OperationID, pub ed25519.PublicKey) {
	t.Helper()
	exec(t, f.ctx, f.admin, `UPDATE receipt_inbox
		SET received_at=now()-interval '2 days', processed_at=now()-interval '25 hours'
		WHERE org_id=$1 AND processed_at IS NOT NULL`, orgA.String())
	exec(t, f.ctx, f.admin, `INSERT INTO receipt_inbox (org_id,frame,received_at,processed_at)
		SELECT $1,'old',now()-interval '2 days',now()-interval '25 hours' FROM generate_series(1,59)`, orgA.String())
	exec(t, f.ctx, f.admin, `INSERT INTO receipt_inbox (org_id,frame,received_at,processed_at)
		VALUES ($1,'recent',now()-interval '23 hours',now()-interval '23 hours'),
		                 ($1,'pending',now()-interval '2 days',NULL),
		                 ($2,'other organization',now()-interval '2 days',now()-interval '25 hours')`,
		orgA.String(), orgB.String())

	for _, want := range []int64{64, 1, 0} {
		removed, err := f.worker.PruneReceiptInbox(f.ctx, orgA)
		must(t, err)
		if removed != want {
			t.Fatalf("pruned %d inbox frames, want %d", removed, want)
		}
	}
	rows, err := f.admin.Query(f.ctx, `SELECT convert_from(frame, 'UTF8') FROM receipt_inbox ORDER BY frame`)
	must(t, err)
	frames, err := pgx.CollectRows(rows, pgx.RowTo[string])
	must(t, err)
	if !slices.Equal(frames, []string{"other organization", "pending", "recent"}) {
		t.Fatalf("unexpected retained frames: %v", frames)
	}

	var signingBytes, signature []byte
	must(t, f.admin.QueryRow(f.ctx, `SELECT report_signing_bytes, report_signature FROM work_receipts WHERE operation_id=$1`,
		ports.ID(op).String()).Scan(&signingBytes, &signature))
	if !ed25519.Verify(pub, signingBytes, signature) {
		t.Fatal("stored receipt signature did not verify after raw frame deletion")
	}
}

func (f *fixture) checkACL(t *testing.T) {
	t.Helper()
	table := "codename_queue.delivery"
	if f.kind == "river" {
		table = "codename_queue.river_job"
	}
	denied := func(err error) {
		t.Helper()
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Fatalf("expected insufficient privilege: %v", err)
		}
	}
	for _, role := range []string{"api", "gateway", "signer", "recovery"} {
		pool := rawPool(t, f.ctx, f.dsns[role], role)
		for _, stmt := range []string{"SELECT * FROM " + table, "INSERT INTO " + table + " DEFAULT VALUES",
			"UPDATE " + table + " SET state='running'", "DELETE FROM " + table} {
			_, err := pool.Exec(f.ctx, stmt)
			denied(err)
		}
	}
	gateway := rawPool(t, f.ctx, f.dsns["gateway"], "gateway")
	for _, stmt := range []string{"SELECT * FROM receipt_inbox", "UPDATE receipt_inbox SET processed_at=now()",
		"DELETE FROM receipt_inbox", "SELECT * FROM operations"} {
		_, err := gateway.Exec(f.ctx, stmt)
		denied(err)
	}
	denied(pgx.BeginFunc(f.ctx, gateway, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, "SELECT set_config('app.org_id',$1,true)", orgB.String()); err != nil {
			return err
		}
		_, err := tx.Exec(f.ctx, "INSERT INTO receipt_inbox (org_id,frame) VALUES ($1,'x')", orgA.String())
		return err
	}))
	if f.kind == "river" {
		var invalid int
		must(t, f.admin.QueryRow(f.ctx, `SELECT count(*) FROM pg_class AS c
			JOIN pg_namespace AS n ON n.oid=c.relnamespace
			WHERE n.nspname='codename_queue' AND c.relkind='r'
			AND (NOT (c.relrowsecurity AND c.relforcerowsecurity) OR pg_get_userbyid(c.relowner)<>'codename_migrator')`).Scan(&invalid))
		if invalid != 0 {
			t.Fatalf("invalid River table policies or owners: %d", invalid)
		}
		var unscoped int
		worker := rawPool(t, f.ctx, f.dsns["worker"], "worker")
		must(t, worker.QueryRow(f.ctx, "SELECT count(*) FROM codename_queue.river_job").Scan(&unscoped))
		if unscoped != 0 {
			t.Fatalf("unscoped worker saw %d jobs", unscoped)
		}
		_, err := worker.Exec(f.ctx, "SELECT * FROM codename_queue.river_migration")
		denied(err)
	}
}
