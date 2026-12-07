//go:build integration

package postgres_test

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// Scaling a serving Docker placement up keeps the active slot where it is and
// reserves only the new slot, on a host that holds no slot of the placement
// (D-012). Without such a host the rollout refuses with E-RUN-002.
func TestDockerScaleUpReservesTheNewSlotOnAnotherHost(t *testing.T) {
	digest := work.Digest{0x73}
	ctx, admin, dsns := releasedOCIFixture(t, digest.String())
	installation := work.ID{6: 0x40, 8: 0x80, 15: 1}
	org, op := mustID(t, historyOrg), model.OperationID(mustID(t, historyOwn))
	worker, err := postgres.OpenWorker(ctx, dsns["worker"], installation, 2, time.Minute)
	require(t, err)
	defer worker.Close()
	source, err := worker.DockerStepSource(ctx, ports.StepKey{OrganizationID: org, OperationID: op, TrustGeneration: 1})
	require(t, err)
	actor, err := model.NewSubject(model.SubjectID(newFixtureID(t)), model.SubjectSystem)
	require(t, err)
	scope, err := model.NewTenantScope(actor, work.ScopeEnvironment, model.ScopeRef{InstallationID: installation,
		OrganizationID: org, ProjectID: source.Project, EnvironmentID: source.Environment})
	require(t, err)
	binding := postgres.DockerSecretBinding{Secret: newFixtureID(t), Ref: work.RuntimeSecret{Key: "APP_TOKEN", Version: newFixtureID(t)}}
	public := sha256.Sum256([]byte("scale-up node fixture"))
	seedDockerRuntimeSecret(t, ctx, admin, org, source, binding, newFixtureID(t), sha256.Sum256(public[:]), public, [32]byte{})
	second := seedDockerReservationCandidates(t, ctx, admin, org, op, source)
	// The placement served one slot on the first host before the scale plan
	// raised it to two replicas.
	execute(t, ctx, admin, `UPDATE codename.assignments SET retired_at=NULL WHERE id='`+source.Assignment.String()+`'`)
	reserve := func() error { return worker.EnsureDockerRolloutReservations(ctx, scope, source.Application, op) }

	_, err = admin.Exec(ctx, `UPDATE codename.agent_progress_checkpoints SET docker_workload_lease_until=now()-interval '1 second' WHERE agent_id=$1`, second)
	require(t, err)
	expectCode(t, reserve(), errcode.RUN002)
	if got := reservationSlots(t, ctx, admin, org, source.Placement); len(got) != 1 || got[0].assignment != source.Assignment.String() {
		t.Fatalf("a scale-up without a free host changed the serving slot: %v", got)
	}
	_, err = admin.Exec(ctx, `UPDATE codename.agent_progress_checkpoints SET docker_workload_lease_until=now()+interval '5 minutes' WHERE agent_id=$1`, second)
	require(t, err)

	require(t, reserve())
	slots := reservationSlots(t, ctx, admin, org, source.Placement)
	if len(slots) != 2 || slots[0].slot != 1 || slots[0].assignment != source.Assignment.String() ||
		slots[0].target != source.Target.String() || slots[1].slot != 2 || slots[1].target == slots[0].target {
		t.Fatalf("scale-up must keep slot 1 and place slot 2 on another host: %v", slots)
	}
	require(t, reserve())
	if again := reservationSlots(t, ctx, admin, org, source.Placement); len(again) != 2 || again[0] != slots[0] || again[1] != slots[1] {
		t.Fatalf("a repeated reservation moved a slot: %v → %v", slots, again)
	}
}
