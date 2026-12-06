//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/jackc/pgx/v5"
)

const (
	historyOrg      = "00000000-0000-4000-8000-00000000000a"
	historyTarget   = "00000000-0000-4000-8000-0000000000a5"
	historyAgent    = "00000000-0000-4000-8000-0000000000a6"
	historyEarlier  = "00000000-0000-4000-8000-0000000000f1"
	historyOwn      = "00000000-0000-4000-8000-0000000000f2"
	historyResource = "00000000-0000-4000-8000-0000000000c5"
)

// signedRecord is signer-recorded work on the fixture's docker target.
type signedRecord struct {
	operation, resource, action, role, input   string
	step, generation, fence, trust, enrollment int
	signedAgo                                  time.Duration
	expired                                    bool
	receipt                                    string
}

func insertSignedRecord(t *testing.T, ctx context.Context, admin *pgx.Conn, r signedRecord) {
	t.Helper()
	insertSignedRecordForAgent(t, ctx, admin, r, historyTarget, historyAgent)
}

func insertSignedRecordForAgent(t *testing.T, ctx context.Context, admin *pgx.Conn, r signedRecord, target, agent string) {
	t.Helper()
	issued := "now()"
	if r.expired {
		issued = "now()-interval '2 minutes'"
	}
	statements := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO codename.operation_steps(org_id,operation_id,step_no,target_id,agent_id,work_digest)
VALUES ($1,$2,$3,$4,$5,sha256($6::bytea))`, []any{historyOrg, r.operation, r.step, target, agent, []byte(r.input)}},
		{`INSERT INTO codename.step_signing_intents(org_id,operation_id,step_no,sequence_no,attempt,target_id,agent_id,role,
resource_id,resource_generation,resource_fence,work_digest,nonce,authorized_action,canonical_input,issued_at,expires_at,
policy_generation,enrollment_generation,trust_generation,lease_fence)
VALUES ($1,$2::uuid,$3::integer,1,1,$4,$5,$6,$7,$8,$9,sha256($10::bytea),sha256(convert_to($2::uuid::text||':'||$3::integer::text,'UTF8')),$11,$10,` + issued + `,` +
			issued + `+interval '10 seconds',1,$12,$13,1)`, []any{historyOrg, r.operation, r.step, target, agent, r.role,
			r.resource, r.generation, r.fence, []byte(r.input), r.action, r.enrollment, r.trust}},
		{`INSERT INTO codename.signed_envelopes(org_id,operation_id,step_no,sequence_no,key_id,signature,signed_at)
VALUES ($1,$2,$3,1,'fixture',decode(repeat('00',64),'hex'),now()-make_interval(secs=>$4))`,
			[]any{historyOrg, r.operation, r.step, r.signedAgo.Seconds()}},
	}
	if r.receipt != "" {
		statements = append(statements, struct {
			sql  string
			args []any
		}{`INSERT INTO codename.work_receipts(org_id,operation_id,step_no,work_digest,sequence_no,attempt,agent_id,target_id,phase,
observed_generation,report_counter,report_content_digest,report_digest,report_signing_bytes,report_key_id,report_signature)
VALUES ($1,$2,$3,sha256($4::bytea),1,1,$5,$6,$7,1,1,sha256($4::bytea),sha256($8::bytea),$8,'fixture',decode(repeat('00',64),'hex'))`,
			[]any{historyOrg, r.operation, r.step, []byte(r.input), agent, target, r.receipt, []byte("report " + r.input)}})
	}
	for _, statement := range statements {
		if _, err := admin.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("insert signed record %s step %d: %v", r.operation, r.step, err)
		}
	}
}

// The signer's discard evidence reads the whole history of a slot and of its
// routes. Starts under an earlier enrollment, more than the old receipt limit,
// other operations' route work and route work the edge rejected or never
// accepted do not hide what served. The worker carries the same last applied
// route the signer's baseline reads.
func TestSignerReadsWholeDiscardHistory(t *testing.T) {
	const digestHex = "7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c"
	ctx, admin, dsns := releasedOCIFixture(t, digestHex)
	installation := work.ID{6: 0x40, 8: 0x80, 15: 1}
	org, target, agent := mustID(t, historyOrg), mustID(t, historyTarget), mustID(t, historyAgent)
	worker, err := postgres.OpenWorker(ctx, dsns["worker"], installation, 2, time.Minute)
	require(t, err)
	defer worker.Close()
	signer, err := postgres.Open(ctx, dsns["signer"], postgres.Signer, 1)
	require(t, err)
	defer signer.Close()
	key := ports.StepKey{OrganizationID: org, OperationID: ports.OperationID(mustID(t, historyOwn)),
		TrustGeneration: 1, HolderID: newFixtureID(t)}
	_, err = worker.PrepareDockerStep(ctx, key, func(step postgres.DockerStep) ([]byte, work.Digest, error) {
		input, raw, err := agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
			Application: step.Application, Service: step.Service, Revision: step.Revision, Placement: step.Placement,
			Slot: step.Slot, Repository: step.Repository, ImageDigest: step.ImageDigest, Port: step.Port,
		})
		return raw, input.Digest, err
	})
	require(t, err)
	seedSlotHistory(t, ctx, admin)
	discardRoute, rejectedRoute, unacceptedRoute, openRoute := seedRouteHistory(t, ctx, admin)

	slot := postgres.ManagedStepEvidence{Target: target, Resource: mustID(t, historyResource), Fence: 100}
	shift := func(route work.ID, generation uint64) postgres.DockerRouteShift {
		return postgres.DockerRouteShift{ID: route, Target: target, Agent: agent, Step: 900, Generation: generation}
	}
	err = signer.InSigningStep(ctx, installation, key, func(tx *postgres.SigningStepTx) error {
		checkSlotHistory(t, ctx, tx, slot)
		routes, err := tx.DiscardRoutes(ctx, target, []postgres.DockerRouteShift{shift(discardRoute, 3)})
		if err != nil {
			return err
		}
		if len(routes.Signed) != 1 || string(routes.Signed[0]) != "route after" || routes.Pending {
			t.Fatalf("discard route work since this operation started: %q pending=%t", routes.Signed, routes.Pending)
		}
		checkAppliedRoutes(t, ctx, tx, target, shift, map[work.ID]bool{unacceptedRoute: false, rejectedRoute: false, openRoute: true},
			map[work.ID]string{rejectedRoute: "rejected applied", unacceptedRoute: "unaccepted applied"})
		baseline, found, err := tx.RouteShiftReceipt(ctx, postgres.ManagedStepEvidence{Shift: shift(unacceptedRoute, 3)}, false)
		if err != nil || !found || !bytes.Equal(baseline.Receipt.Input, []byte("unaccepted applied")) {
			t.Fatalf("signer route baseline: %+v %t %v", baseline, found, err)
		}
		carried, err := tx.CarriedDockerRoute(ctx, postgres.ManagedStepEvidence{Shift: shift(unacceptedRoute, 3)})
		if err != nil || !carried.Found || !bytes.Equal(carried.Prior.Receipt.Input, []byte("unaccepted applied")) {
			t.Fatalf("signer carried route: %+v %v", carried, err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("signer could not read the discard history: %v", err)
	}
	carried, err := worker.CarriedDockerRoute(ctx, key, postgres.DockerStep{}, shift(unacceptedRoute, 3))
	if err != nil || !carried.Found || !bytes.Equal(carried.Prior.Receipt.Input, []byte("unaccepted applied")) ||
		carried.Prior.Step != 310 {
		t.Fatalf("the worker must carry the route applied before the unaccepted work: %+v %v", carried, err)
	}
}

// seedSlotHistory records a start under trust 3 and enrollment 5, forty later
// starts (one rejected, one expired unaccepted), a completed retirement, this operation's prepare, an unsigned intent
// and work past the fence on the slot.
func seedSlotHistory(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	insertSignedRecord(t, ctx, admin, signedRecord{operation: historyEarlier, resource: historyResource, action: "EnsureRevision",
		role: "workload", input: "old enrollment start", step: 100, generation: 1, fence: 2, trust: 3, enrollment: 5,
		signedAgo: time.Hour, receipt: "Completed"})
	// The first of the forty starts was rejected and the second expired
	// unaccepted; the others have no outcome.
	for i := range 40 {
		insertSignedRecord(t, ctx, admin, signedRecord{operation: historyEarlier, resource: historyResource, action: "EnsureRevision",
			role: "workload", input: fmt.Sprintf("start %d", i), step: 101 + i, generation: 1, fence: 3 + i, trust: 1, enrollment: 1,
			signedAgo: time.Hour, receipt: map[int]string{0: "Rejected"}[i], expired: i == 1})
	}
	insertSignedRecord(t, ctx, admin, signedRecord{operation: historyEarlier, resource: historyResource, action: "RetireRevision",
		role: "workload", input: "retirement", step: 150, generation: 1, fence: 50, trust: 1, enrollment: 1,
		signedAgo: time.Hour, receipt: "Completed"})
	insertSignedRecord(t, ctx, admin, signedRecord{operation: historyOwn, resource: historyResource, action: "EnsureRevision",
		role: "workload", input: "own prepare", step: 30, generation: 1, fence: 60, trust: 1, enrollment: 1,
		signedAgo: time.Minute, receipt: "Completed"})
	insertSignedRecord(t, ctx, admin, signedRecord{operation: historyEarlier, resource: historyResource, action: "EnsureRevision",
		role: "workload", input: "past the fence", step: 151, generation: 1, fence: 100, trust: 1, enrollment: 1, signedAgo: time.Hour})
	execute(t, ctx, admin, `INSERT INTO codename.operation_steps(org_id,operation_id,step_no,target_id,agent_id,work_digest)
VALUES ('`+historyOrg+`','`+historyEarlier+`',152,'`+historyTarget+`','`+historyAgent+`',sha256('unsigned'::bytea));
INSERT INTO codename.step_signing_intents(org_id,operation_id,step_no,sequence_no,attempt,target_id,agent_id,role,resource_id,
resource_generation,resource_fence,work_digest,nonce,authorized_action,canonical_input,issued_at,expires_at,policy_generation,
enrollment_generation,trust_generation,lease_fence)
VALUES ('`+historyOrg+`','`+historyEarlier+`',152,1,1,'`+historyTarget+`','`+historyAgent+`','workload','`+historyResource+`',
1,61,sha256('unsigned'::bytea),sha256('unsigned nonce'::bytea),'EnsureRevision','unsigned',now(),now()+interval '10 seconds',1,1,1,1);`)
}

// seedRouteHistory records another operation's route work before and after
// this operation's first signature, a route whose latest work the edge
// rejected after an applied one, a route whose latest work the node journal
// proves it never accepted, and a route with open work.
func seedRouteHistory(t *testing.T, ctx context.Context, admin *pgx.Conn) (discard, rejected, unaccepted, open work.ID) {
	t.Helper()
	// Route work for S-3: another operation's work before and after this
	// operation's first signature.
	discardRoute := newFixtureID(t)
	for _, r := range []signedRecord{
		{operation: historyEarlier, input: "route before", step: 200, generation: 1, fence: 1, signedAgo: time.Hour},
		{operation: historyEarlier, input: "route after", step: 201, generation: 2, fence: 2, signedAgo: time.Second},
	} {
		r.resource, r.action, r.role, r.trust, r.enrollment, r.receipt = discardRoute.String(), "ApplyRoute", "edge", 1, 1, "Completed"
		insertSignedRecord(t, ctx, admin, r)
	}
	// A route whose latest work the edge rejected after an applied one, and
	// a route whose latest work the node journal proves it never accepted.
	rejectedRoute, unacceptedRoute, openRoute := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	for _, r := range []signedRecord{
		{resource: rejectedRoute.String(), input: "rejected applied", step: 300, generation: 1, fence: 1, receipt: "Completed"},
		{resource: rejectedRoute.String(), input: "rejected latest", step: 301, generation: 2, fence: 2, receipt: "Rejected"},
		{resource: unacceptedRoute.String(), input: "unaccepted applied", step: 310, generation: 1, fence: 1, receipt: "Completed"},
		{resource: unacceptedRoute.String(), input: "unaccepted latest", step: 311, generation: 2, fence: 2, expired: true},
		{resource: openRoute.String(), input: "open route", step: 320, generation: 1, fence: 1},
	} {
		r.operation, r.action, r.role, r.trust, r.enrollment, r.signedAgo = historyEarlier, "ApplyRoute", "edge", 1, 1, time.Hour
		insertSignedRecord(t, ctx, admin, r)
	}
	execute(t, ctx, admin, `UPDATE codename.agent_progress_checkpoints SET journal_proven_counter=counter,journal_proven_at=now()
WHERE (org_id,agent_id)=('`+historyOrg+`','`+historyAgent+`')`)
	return discardRoute, rejectedRoute, unacceptedRoute, openRoute
}

func checkSlotHistory(t *testing.T, ctx context.Context, tx *postgres.SigningStepTx, slot postgres.ManagedStepEvidence) {
	t.Helper()
	history, err := tx.InstanceHistory(ctx, slot)
	if err != nil || len(history) != 43 || history[0].Trust != 3 || history[0].Enrollment != 5 || history[0].Retire ||
		string(history[0].Receipt.Input) != "old enrollment start" || len(history[0].Receipt.Signature) != 64 ||
		!history[41].Retire || len(history[41].Receipt.Signature) != 64 || history[42].Operation != mustID(t, historyOwn) {
		t.Fatalf("slot history is incomplete: %d records %+v %v", len(history), history, err)
	}
	// A start's rejection is read for the signer to verify, a start the node
	// journal proves it never accepted is marked, and a start with no outcome
	// is neither.
	rejected, unaccepted, unknown := history[1], history[2], history[3]
	if rejected.Step != 101 || len(rejected.Receipt.Signature) != 64 || rejected.Unaccepted || history[0].Unaccepted ||
		!unaccepted.Unaccepted || len(unaccepted.Receipt.Signature) != 0 ||
		unknown.Unaccepted || len(unknown.Receipt.Signature) != 0 {
		t.Fatalf("start outcomes: rejected %+v unaccepted %+v unknown %+v", rejected, unaccepted, unknown)
	}
}

// checkAppliedRoutes checks M3's open route work and the last applied route a
// discard reads past rejected and unaccepted work.
func checkAppliedRoutes(t *testing.T, ctx context.Context, tx *postgres.SigningStepTx, target work.ID,
	shift func(work.ID, uint64) postgres.DockerRouteShift, open map[work.ID]bool, applied map[work.ID]string) {
	t.Helper()
	for route, want := range open {
		record, err := tx.DiscardRoutes(ctx, target, []postgres.DockerRouteShift{shift(route, 3)})
		if err != nil || record.Pending != want {
			t.Fatalf("route %s pending=%t, want %t: %v", route, record.Pending, want, err)
		}
	}
	for route, want := range applied {
		served, err := tx.LastCompletedRoute(ctx, shift(route, 3))
		if err != nil || !served.Found || !bytes.Equal(served.Prior.Receipt.Input, []byte(want)) {
			t.Fatalf("last applied route %s: %+v %v", want, served, err)
		}
	}
}
