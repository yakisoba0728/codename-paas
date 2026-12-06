//go:build integration

package postgres_test

import (
	"context"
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
	"github.com/jackc/pgx/v5"
)

// A later OCI deployment of the same digest and spec reuses the immutable revision an
// earlier, cancelled operation registered. Its accepted release pins that revision, and
// both the worker and the signer must resolve the step from the release.
func TestDockerReleaseResolvesReusedOCIRevision(t *testing.T) {
	const digestHex = "5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b"
	ctx, admin, dsns := releasedOCIFixture(t, digestHex)
	installation := work.ID{6: 0x40, 8: 0x80, 15: 1}
	org := work.ID{6: 0x40, 8: 0x80, 15: 0x0a}
	revision := work.ID{6: 0x40, 8: 0x80, 15: 0xe8}
	worker, err := postgres.OpenWorker(ctx, dsns["worker"], installation, 2, time.Minute)
	require(t, err)
	defer worker.Close()
	signer, err := postgres.Open(ctx, dsns["signer"], postgres.Signer, 1)
	require(t, err)
	defer signer.Close()

	key := ports.StepKey{OrganizationID: org, OperationID: ports.OperationID(work.ID{6: 0x40, 8: 0x80, 15: 0xf2}),
		TrustGeneration: 1, HolderID: newFixtureID(t)}
	step, err := worker.DockerStepSource(ctx, key)
	if err != nil {
		t.Fatalf("worker could not resolve the step of the released revision: %v", err)
	}
	if step.Revision != revision || step.ImageDigest.String() != digestHex {
		t.Fatalf("worker resolved revision %s at %s", step.Revision, step.ImageDigest)
	}
	_, err = worker.PrepareDockerStep(ctx, key, func(step postgres.DockerStep) ([]byte, work.Digest, error) {
		input, raw, err := agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
			Application: step.Application, Service: step.Service, Revision: step.Revision, Placement: step.Placement,
			Slot: step.Slot, Repository: step.Repository, ImageDigest: step.ImageDigest, Port: step.Port,
		})
		return raw, input.Digest, err
	})
	require(t, err)
	err = signer.InSigningStep(ctx, installation, key, func(tx *postgres.SigningStepTx) error {
		e, err := tx.Evidence(ctx)
		if err == nil && (e.Revision != revision || e.ImageDigest != step.ImageDigest) {
			t.Fatal("signer resolved a different revision than the release pinned")
		}
		return err
	})
	if err != nil {
		t.Fatalf("signer could not resolve the step of the released revision: %v", err)
	}

	// A release that pins a revision of another digest stays unresolved.
	execute(t, ctx, admin, `UPDATE codename.change_plans SET typed_input=jsonb_set(typed_input,'{oci,digest}',
    to_jsonb('sha256:'||repeat('6c',32))) WHERE id='00000000-0000-4000-8000-0000000000fa'`)
	if _, err := worker.DockerStepSource(ctx, key); err == nil {
		t.Fatal("worker resolved a released revision whose image the plan did not approve")
	}
}

// releasedOCIFixture seeds the R2 product application and an operation f2 whose
// accepted release pins revision e8 of the given digest on placement e4.
func releasedOCIFixture(t *testing.T, digestHex string) (context.Context, *pgx.Conn, map[string]string) {
	t.Helper()
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, dsn)
	run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"),
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up")
	runSQLFixture(t, ctx, admin, dsns, "seed.sql")
	base := read(t, "../docker/r2_product_seed.sql")
	execute(t, ctx, admin, strings.NewReplacer("IMG_HEX", digestHex, "REPO", "example.invalid/cn-r3a-fixture").Replace(base))
	// The seed's operation f1 registered revision e8 and was cancelled. Operation f2
	// deploys the same digest from its own plan, and its release pins revision e8.
	execute(t, ctx, admin, `
UPDATE codename.installations SET issuance_locked=false;
UPDATE codename.operations SET phase='Cancelled',finished_at=now() WHERE id='00000000-0000-4000-8000-0000000000f1';
INSERT INTO codename.change_plans (org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
    input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,runbuild_source,base_generation,
    base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
SELECT org_id,'00000000-0000-4000-8000-0000000000fa',project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
    sha256('reused-input'::bytea),diff_digest,sha256('reused-plan'::bytea),typed_input,sanitized_diff,runbuild_source,base_generation,
    base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at
FROM codename.change_plans WHERE id='00000000-0000-4000-8000-0000000000a9';
INSERT INTO codename.operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation)
SELECT org_id,'00000000-0000-4000-8000-0000000000f2',project_id,environment_id,id,plan_digest,actor_id,subject_kind,subject_id,action,
    'environment','managed','00000000-0000-4000-8000-0000000000df',1,1
FROM codename.change_plans WHERE id='00000000-0000-4000-8000-0000000000fa';
INSERT INTO codename.operation_index (id,org_id) VALUES ('00000000-0000-4000-8000-0000000000f2','00000000-0000-4000-8000-00000000000a');
INSERT INTO codename.operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,authority,principal_user_id,principal_session_id)
SELECT org_id,'00000000-0000-4000-8000-0000000000f2',policy_generation,subject_id,authorized_by,sha256('reused-plan'::bytea),authority,principal_user_id,principal_session_id
FROM codename.operation_authorizations WHERE operation_id='00000000-0000-4000-8000-0000000000f1';
INSERT INTO codename.releases (org_id,project_id,environment_id,application_id,id,revision_id,generation,phase)
SELECT org_id,project_id,environment_id,id,'00000000-0000-4000-8000-0000000000f2','00000000-0000-4000-8000-0000000000e8',generation,'Pending'
FROM codename.applications WHERE id='00000000-0000-4000-8000-0000000000a8';
INSERT INTO codename.release_placements (org_id,project_id,environment_id,application_id,release_id,placement_id)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3',
    '00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000f2','00000000-0000-4000-8000-0000000000e4');
UPDATE codename.operations SET release_id='00000000-0000-4000-8000-0000000000f2' WHERE id='00000000-0000-4000-8000-0000000000f2';
`)
	return ctx, admin, dsns
}
