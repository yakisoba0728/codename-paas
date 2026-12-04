//go:build integration

package routing_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/routing"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func TestEdgeSigningFencesUnknownUnacknowledgedWork(t *testing.T) {
	keys := routeCertificates(t)
	const backend = "10.12.0.2"
	db := openRouteDatabase(t, keys, backend)
	challenge := db.challenge(backend)
	op := db.applyRoute(1, backend, goodRoutePort, challenge, false)
	store, err := postgres.OpenWorker(db.ctx, db.roles["worker"], routeID(edgeInstall), 2, time.Minute)
	check(t, err)
	t.Cleanup(store.Close)
	key := ports.StepKey{OrganizationID: routeID(edgeOrg), OperationID: ports.OperationID(op.op),
		Step: 1, HolderID: routeID(edgeWorker), TrustGeneration: 1}
	intent, fence := loadEdgeWorkFence(t, db, store, key)
	authority := edgeTestSigner(t, db, keys)
	ref := ports.ApprovedStepRef{Key: key, Fence: fence}
	_, err = authority.SignApprovedStep(db.ctx, ref)
	requireRouteError(t, err, cpipc.ErrDenied)
	check(t, store.PrepareEdgeWork(db.ctx, fence, intent, nil))
	checkEdgeFenceResend(t, db, store, authority, ref)
	assertExpiredEdgeWorkIsHeld(t, db, store, authority, ref)

	next := db.applyRoute(2, backend, goodRoutePort, routing.DNSChallenge{}, false)
	key.OperationID = ports.OperationID(next.op)
	intent, fence = loadEdgeWorkFence(t, db, store, key)
	check(t, store.PrepareEdgeWork(db.ctx, fence, intent, nil))
	_, err = authority.SignApprovedStep(db.ctx, ports.ApprovedStepRef{Key: key, Fence: fence})
	requireRouteError(t, err, errcode.RUN002)
	var signed int
	check(t, db.admin.QueryRow(db.ctx, "SELECT count(*) FROM signed_envelopes WHERE operation_id=$1", next.op).Scan(&signed))
	if signed != 0 {
		t.Fatal("an unresolved predecessor authorized new direct route work")
	}
}

func loadEdgeWorkFence(t *testing.T, db *routeDatabase, store *postgres.Store, key ports.StepKey) (postgres.EdgeWork, ports.LeaseFence) {
	t.Helper()
	unknownStep := key
	unknownStep.Step = 5
	_, err := store.EdgeWork(db.ctx, unknownStep, nil)
	requireRouteError(t, err, errcode.ROUTE002)
	intent, err := store.EdgeWork(db.ctx, key, nil)
	check(t, err)
	if intent == nil || intent.Binding.Operation != work.ID(key.OperationID) || intent.Binding.Agent != routeID(edgeAgent) {
		t.Fatalf("worker did not load the approved edge route: %+v", intent)
	}
	prepared, err := signer.PrepareEdgeWork(intent.Binding, intent.CanonicalInput)
	check(t, err)
	check(t, store.EnsureStep(db.ctx, key, prepared.Digest(), intent.Binding.Target, intent.Binding.Agent))
	fence, err := store.Acquire(db.ctx, key)
	check(t, err)
	bad := fence
	bad.Token++
	requireRouteError(t, store.PrepareEdgeWork(db.ctx, bad, *intent, nil), postgres.ErrFenceLost)
	tampered := *intent
	tampered.CanonicalInput = []byte{0}
	requireRouteError(t, store.PrepareEdgeWork(db.ctx, fence, tampered, nil), errcode.ROUTE002)
	return *intent, fence
}

func edgeTestSigner(t *testing.T, db *routeDatabase, keys routePKI) bootstrap.EdgeSigner {
	t.Helper()
	store, err := postgres.Open(db.ctx, db.roles["signer"], postgres.Signer, 2)
	check(t, err)
	t.Cleanup(store.Close)
	key, err := signing.NewEd25519(keys.work.Seed())
	check(t, err)
	return bootstrap.EdgeSigner{Store: store, Installation: routeID(edgeInstall), Key: key}
}

func checkEdgeFenceResend(t *testing.T, db *routeDatabase, worker *postgres.Store, authority bootstrap.EdgeSigner, ref ports.ApprovedStepRef) {
	t.Helper()
	corrupt := ref.Fence
	corrupt.WorkDigest[0] ^= 1
	_, err := worker.ResumeEdgeLease(db.ctx, ref.Key, corrupt.WorkDigest)
	requireRouteError(t, err, postgres.ErrLeaseBusy)
	resumed, err := worker.ResumeEdgeLease(db.ctx, ref.Key, ref.Fence.WorkDigest)
	check(t, err)
	if resumed.Token != ref.Fence.Token || resumed.Attempt != ref.Fence.Attempt || !resumed.ExpiresAt.Equal(ref.Fence.ExpiresAt) {
		t.Fatalf("duplicate delivery changed the edge lease instead of resuming it: %+v", resumed)
	}
	signed, err := authority.SignApprovedStep(db.ctx, ref)
	check(t, err)
	replayed, err := authority.SignApprovedStep(db.ctx, ref)
	check(t, err)
	if !bytes.Equal(ports.WirePayload(signed).Bytes(), ports.WirePayload(replayed).Bytes()) || len(ports.WirePayload(signed).Bytes()) == 0 {
		t.Fatal("replayed lease did not return the originally committed envelope")
	}
}

func assertExpiredEdgeWorkIsHeld(t *testing.T, db *routeDatabase, store *postgres.Store, authority bootstrap.EdgeSigner, ref ports.ApprovedStepRef) {
	t.Helper()
	// Advance the stored lease clock without generating a receipt or invoking another effect.
	db.exec(db.admin, `UPDATE operation_steps SET lease_expires_at=clock_timestamp()-interval '1 second'
		WHERE org_id=$1 AND operation_id=$2 AND step_no=$3`, ref.Key.OrganizationID, ref.Key.OperationID, ref.Key.Step)
	check(t, store.HoldUnacknowledged(db.ctx, ref.Key.OrganizationID))
	_, err := authority.SignApprovedStep(db.ctx, ref)
	requireRouteError(t, err, cpipc.ErrDenied)
	_, err = store.EdgeWork(db.ctx, ref.Key, nil)
	requireRouteError(t, err, postgres.ErrAlreadyDone)
	var phase, reason string
	var signed, received int
	check(t, db.admin.QueryRow(db.ctx, `SELECT phase,reason,
		(SELECT count(*) FROM signed_envelopes e WHERE e.org_id=o.org_id AND e.operation_id=o.id),
		(SELECT count(*) FROM work_receipts r WHERE r.org_id=o.org_id AND r.operation_id=o.id)
		FROM operations o WHERE org_id=$1 AND id=$2`, ref.Key.OrganizationID, ref.Key.OperationID).
		Scan(&phase, &reason, &signed, &received))
	if phase != "Held" || reason != "result-unknown" || signed != 1 || received != 0 {
		t.Fatalf("unacknowledged route was not held: %s %s signed=%d receipts=%d", phase, reason, signed, received)
	}
}
