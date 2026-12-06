//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/jackc/pgx/v5"
)

// A replicated Docker placement runs four steps per slot in slot order. The
// worker and the signer bind each step to the active assignment of the slot its
// position names, and refuse any position outside the approved slots.
func TestDockerReplicaStepsBindTheirSlot(t *testing.T) {
	const digestHex = "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a"
	ctx, admin, dsns := releasedOCIFixture(t, digestHex)
	// Node B joins the group and holds slot 2 of the two-replica placement.
	execute(t, ctx, admin, `
INSERT INTO codename.servers (org_id,id,name,roles,network_provider)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000001a4','srv-replica','{workload}','byo');
INSERT INTO codename.targets (org_id,id,runtime,server_id)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000001a5','docker','00000000-0000-4000-8000-0000000001a4');
INSERT INTO codename.agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000001a6','00000000-0000-4000-8000-0000000001a5','{workload}',
    sha256('replica-node'::bytea),sha256('replica-delivery'::bytea),1,1,now());
INSERT INTO codename.placement_group_targets (org_id,group_id,target_id,runtime)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000e3','00000000-0000-4000-8000-0000000001a5','docker');
INSERT INTO codename.runtime_reservations (org_id,target_id,id,cpu_millicores,memory_bytes)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000001a5','00000000-0000-4000-8000-0000000001e5',100,16777216);
INSERT INTO codename.assignments (org_id,project_id,environment_id,application_id,id,placement_id,group_id,slot,server_id,target_id,reservation_id)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3',
    '00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000001e6','00000000-0000-4000-8000-0000000000e4',
    '00000000-0000-4000-8000-0000000000e3',2,'00000000-0000-4000-8000-0000000001a4','00000000-0000-4000-8000-0000000001a5',
    '00000000-0000-4000-8000-0000000001e5');
UPDATE codename.placements SET desired_replicas=2 WHERE id='00000000-0000-4000-8000-0000000000e4';
`)
	installation := work.ID{6: 0x40, 8: 0x80, 15: 1}
	org := work.ID{6: 0x40, 8: 0x80, 15: 0x0a}
	nodeA, nodeB := work.ID{6: 0x40, 8: 0x80, 15: 0xa5}, work.ID{6: 0x40, 8: 0x80, 14: 0x01, 15: 0xa5}
	slotB := work.ID{6: 0x40, 8: 0x80, 14: 0x01, 15: 0xe6}
	worker, err := postgres.OpenWorker(ctx, dsns["worker"], installation, 2, time.Minute)
	require(t, err)
	defer worker.Close()
	signer, err := postgres.Open(ctx, dsns["signer"], postgres.Signer, 1)
	require(t, err)
	defer signer.Close()
	key := func(step work.StepNumber) ports.StepKey {
		return ports.StepKey{OrganizationID: org, OperationID: ports.OperationID(work.ID{6: 0x40, 8: 0x80, 15: 0xf2}),
			Step: step, TrustGeneration: 1, HolderID: newFixtureID(t)}
	}
	source := func(step work.StepNumber) (postgres.DockerStep, error) {
		return worker.DockerStepSource(ctx, key(step))
	}

	for _, want := range []struct {
		step   work.StepNumber
		slot   uint32
		target work.ID
	}{{0, 1, nodeA}, {1, 1, nodeA}, {2, 1, nodeA}, {3, 1, nodeA}, {4, 2, nodeB}, {5, 2, nodeB}, {6, 2, nodeB}, {7, 2, nodeB}} {
		step, err := source(want.step)
		if err != nil {
			t.Fatalf("worker could not resolve step %d: %v", want.step, err)
		}
		if step.Slot != want.slot || step.Target != want.target || step.Replicas != 2 {
			t.Fatalf("step %d resolved slot %d on %s of %d replicas, want slot %d on %s",
				want.step, step.Slot, step.Target, step.Replicas, want.slot, want.target)
		}
	}
	if step, err := source(4); err != nil || step.Assignment != slotB || step.Stage != postgres.StagePrepare {
		t.Fatalf("slot 2 prepare resolved assignment %s stage %d: %v", step.Assignment, step.Stage, err)
	}
	// Slot 3 is outside the approved count.
	if _, err := source(8); err == nil {
		t.Fatal("worker resolved a step past the placement's approved slots")
	}

	// The signer binds the issued slot 2 work to node B and slot 2.
	prepared := key(4)
	_, err = worker.PrepareDockerStep(ctx, prepared, func(step postgres.DockerStep) ([]byte, work.Digest, error) {
		input, raw, err := agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
			Application: step.Application, Service: step.Service, Revision: step.Revision, Placement: step.Placement,
			Slot: step.Slot, Repository: step.Repository, ImageDigest: step.ImageDigest, Port: step.Port,
		})
		return raw, input.Digest, err
	})
	require(t, err)
	evidence := func() (postgres.ManagedStepEvidence, error) {
		var e postgres.ManagedStepEvidence
		err := signer.InSigningStep(ctx, installation, prepared, func(tx *postgres.SigningStepTx) error {
			var err error
			e, err = tx.Evidence(ctx)
			return err
		})
		return e, err
	}
	e, err := evidence()
	if err != nil {
		t.Fatalf("signer could not resolve slot 2 work: %v", err)
	}
	if e.Slot != 2 || e.Replicas != 2 || e.Target != nodeB {
		t.Fatalf("signer resolved slot %d of %d on %s, want slot 2 of 2 on node B", e.Slot, e.Replicas, e.Target)
	}

	// The approved count must match the active slots.
	execute(t, ctx, admin, `UPDATE codename.placements SET desired_replicas=1 WHERE id='00000000-0000-4000-8000-0000000000e4'`)
	if _, err := evidence(); !errors.Is(err, postgres.ErrNotFound) {
		t.Fatalf("signer resolved slot 2 work of a one-replica placement: %v", err)
	}
	if _, err := source(4); err == nil {
		t.Fatal("worker resolved slot 2 of a one-replica placement")
	}
	execute(t, ctx, admin, `UPDATE codename.placements SET desired_replicas=3 WHERE id='00000000-0000-4000-8000-0000000000e4'`)
	if _, err := source(8); err == nil {
		t.Fatal("worker resolved slot 3 that has no active assignment")
	}
	execute(t, ctx, admin, `UPDATE codename.placements SET desired_replicas=2 WHERE id='00000000-0000-4000-8000-0000000000e4'`)

	// A slot holds one active assignment.
	if _, err := admin.Exec(ctx, `
INSERT INTO codename.runtime_reservations (org_id,target_id,id,cpu_millicores,memory_bytes)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a5','00000000-0000-4000-8000-0000000002e5',100,16777216);
INSERT INTO codename.assignments (org_id,project_id,environment_id,application_id,id,placement_id,group_id,slot,server_id,target_id,reservation_id)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3',
    '00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000002e6','00000000-0000-4000-8000-0000000000e4',
    '00000000-0000-4000-8000-0000000000e3',2,'00000000-0000-4000-8000-0000000000a4','00000000-0000-4000-8000-0000000000a5',
    '00000000-0000-4000-8000-0000000002e5')`); err == nil {
		t.Fatal("a placement accepted a duplicate active slot")
	}

	// Work issued for node B cannot be signed once slot 2 belongs to node A.
	swapSlots(t, ctx, admin)
	if _, err := evidence(); !errors.Is(err, postgres.ErrNotFound) {
		t.Fatalf("signer signed slot 2 work for a node that does not hold slot 2: %v", err)
	}
	if step, err := source(4); err != nil || step.Target != nodeA {
		t.Fatalf("after the swap, slot 2 resolved %s: %v", step.Target, err)
	}
}

func swapSlots(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	execute(t, ctx, admin, `
UPDATE codename.assignments SET slot=99 WHERE id='00000000-0000-4000-8000-0000000000e6';
UPDATE codename.assignments SET slot=1 WHERE id='00000000-0000-4000-8000-0000000001e6';
UPDATE codename.assignments SET slot=2 WHERE id='00000000-0000-4000-8000-0000000000e6';
`)
}
