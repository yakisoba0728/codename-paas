//go:build integration

package postgres_test

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// The signer reads the route and retirement records a failed candidate's
// discard depends on with its own grants, under the route lock a shift takes.
func TestSignerReadsDiscardRecords(t *testing.T) {
	const digestHex = "7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b"
	ctx, _, dsns := releasedOCIFixture(t, digestHex)
	installation := work.ID{6: 0x40, 8: 0x80, 15: 1}
	org := work.ID{6: 0x40, 8: 0x80, 15: 0x0a}
	target, server := work.ID{6: 0x40, 8: 0x80, 15: 0xa5}, work.ID{6: 0x40, 8: 0x80, 15: 0xa4}
	worker, err := postgres.OpenWorker(ctx, dsns["worker"], installation, 2, time.Minute)
	require(t, err)
	defer worker.Close()
	signer, err := postgres.Open(ctx, dsns["signer"], postgres.Signer, 1)
	require(t, err)
	defer signer.Close()

	key := ports.StepKey{OrganizationID: org, OperationID: ports.OperationID(work.ID{6: 0x40, 8: 0x80, 15: 0xf2}),
		TrustGeneration: 1, HolderID: newFixtureID(t)}
	_, err = worker.PrepareDockerStep(ctx, key, func(step postgres.DockerStep) ([]byte, work.Digest, error) {
		input, raw, err := agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
			Application: step.Application, Service: step.Service, Revision: step.Revision, Placement: step.Placement,
			Slot: step.Slot, Repository: step.Repository, ImageDigest: step.ImageDigest, Port: step.Port,
		})
		return raw, input.Digest, err
	})
	require(t, err)
	route := postgres.DockerRouteShift{ID: newFixtureID(t), Target: target, Agent: work.ID{6: 0x40, 8: 0x80, 15: 0xa6}}
	err = signer.InSigningStep(ctx, installation, key, func(tx *postgres.SigningStepTx) error {
		if err := tx.LockDiscardRoutes(ctx, []postgres.DockerRouteShift{route}); err != nil {
			return err
		}
		record, err := tx.DiscardRoutes(ctx, target, []postgres.DockerRouteShift{route})
		if err != nil {
			return err
		}
		if record.Server != server || record.Pending || len(record.Signed) != 0 {
			t.Fatalf("signer read discard routes %+v", record)
		}
		if other, err := tx.DiscardRoutes(ctx, newFixtureID(t), []postgres.DockerRouteShift{route}); !errors.Is(err, postgres.ErrNotFound) || other.Server != (work.ID{}) {
			t.Fatalf("알 수 없는 워크로드 대상을 정리할 서버로 승인했습니다: %+v, %v", other, err)
		}
		retirements, err := tx.OperationRetirements(ctx, target)
		if err != nil || len(retirements) != 0 {
			t.Fatalf("signer read retirements %d: %v", len(retirements), err)
		}
		served, err := tx.LastCompletedRoute(ctx, route)
		if err != nil || served.Found {
			t.Fatalf("signer read a completed route that does not exist: %+v %v", served, err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("signer could not read the discard records: %v", err)
	}
}
