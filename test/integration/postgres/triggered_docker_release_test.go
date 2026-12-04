//go:build integration

package postgres_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestTriggeredDockerReleaseRequiresVerifiedBuild(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, dsn)
	run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"),
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up")
	runSQLFixture(t, ctx, admin, dsns, "seed.sql")
	const digestHex = "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a"
	// Reuse the Docker fixture's workload placement and artifact, then add the
	// independent trigger, build receipt, and release approval for that app.
	base := read(t, "../docker/r2_product_seed.sql")
	execute(t, ctx, admin, strings.NewReplacer("IMG_HEX", digestHex, "REPO", "example.invalid/cn-r3a-fixture").Replace(base))
	runSQLFixture(t, ctx, admin, dsns, "triggered_docker_release.sql")
	installation := work.ID{6: 0x40, 8: 0x80, 15: 1}
	org := work.ID{6: 0x40, 8: 0x80, 15: 0x0a}
	operation := work.ID{6: 0x40, 8: 0x80, 15: 0x31}
	worker, err := postgres.OpenWorker(ctx, dsns["worker"], installation, 2, time.Minute)
	require(t, err)
	defer worker.Close()
	signer, err := postgres.Open(ctx, dsns["signer"], postgres.Signer, 1)
	require(t, err)
	defer signer.Close()

	key := ports.StepKey{OrganizationID: org, OperationID: ports.OperationID(operation),
		TrustGeneration: 1, HolderID: newFixtureID(t)}
	step, err := worker.DockerStepSource(ctx, key)
	require(t, err)
	if step.ImageDigest.String() != digestHex || step.Repository != "example.invalid/cn-r3a-fixture" {
		t.Fatalf("worker resolved the wrong build artifact: %s %s", step.Repository, step.ImageDigest)
	}
	_, err = worker.PrepareDockerStep(ctx, key, func(step postgres.DockerStep) ([]byte, work.Digest, error) {
		input, raw, err := agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
			Application: step.Application, Service: step.Service, Revision: step.Revision, Placement: step.Placement,
			Slot: step.Slot, Repository: step.Repository, ImageDigest: step.ImageDigest, Port: step.Port,
		})
		return raw, input.Digest, err
	})
	require(t, err)
	evidence := func(tx *postgres.SigningStepTx) error {
		e, err := tx.Evidence(ctx)
		if err == nil && (e.ImageDigest != step.ImageDigest || e.Observation == (work.ID{}) ||
			e.VerifiedBuild == (work.ID{}) || e.Credential != (work.ID{})) {
			t.Fatal("signer resolved inconsistent trigger evidence")
		}
		return err
	}
	require(t, signer.InSigningStep(ctx, installation, key, evidence))
	// Keep the approved revision and worker proposal while breaking the
	// independent build-to-artifact digest binding.
	execute(t, ctx, admin, "UPDATE codename.verified_builder_evidence SET image_digest=sha256('other build')")
	if err := signer.InSigningStep(ctx, installation, key, evidence); !errors.Is(err, postgres.ErrNotFound) {
		t.Fatalf("signer accepted a trigger with a mismatched verified digest: %v", err)
	}
	execute(t, ctx, admin, "UPDATE codename.verified_builder_evidence SET image_digest=decode('"+digestHex+"','hex')")
	execute(t, ctx, admin, "UPDATE codename.secret_versions SET revoked_at=now() WHERE purpose='source-key'")
	if err := signer.InSigningStep(ctx, installation, key, evidence); !errors.Is(err, postgres.ErrNotFound) {
		t.Fatalf("signer accepted a trigger after source authority was revoked: %v", err)
	}
}
