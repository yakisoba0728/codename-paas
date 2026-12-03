//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func checkBackupWorkerInvalidEvidence(t *testing.T, ctx context.Context, admin *pgx.Conn, store *postgres.Store,
	scope model.ScopeRef, backup, operation work.ID,
) {
	t.Helper()
	job := findAcceptedBackupWork(t, ctx, store, scope, operation)
	fence, grant, err := store.StartBackupJob(ctx, job)
	require(t, err)
	input := job.ArchiveRequest(grant, work.Digest{1})
	if !job.IsVerification() || input.Artifact == (work.Digest{}) || input.Manifest == (work.Digest{}) {
		t.Fatalf("verification did not bind the approved evidence: %+v", input)
	}
	report := ports.BackupArchiveResult{Artifact: input.Artifact, Manifest: work.Digest{42}}
	require(t, store.FinishBackupJob(ctx, job, fence, report, nil))
	var operationPhase, backupPhase, result string
	var hasFalseDigest, sameManifest bool
	require(t, admin.QueryRow(ctx, `SELECT o.phase,b.phase,v.result_code,v.observed_digest IS NOT NULL,
		b.encrypted_manifest_digest=$4 FROM codename.backups b JOIN codename.backup_verifications v
		ON (v.org_id,v.backup_id)=(b.org_id,b.id) JOIN codename.operations o ON (o.org_id,o.id)=(v.org_id,v.operation_id)
		WHERE b.org_id=$1 AND b.id=$2 AND o.id=$3`, scope.OrganizationID, backup, operation, input.Manifest[:]).
		Scan(&operationPhase, &backupPhase, &result, &hasFalseDigest, &sameManifest))
	if operationPhase != "Failed" || backupPhase != "VerifyFailed" || result != string(errcode.BACKUP001) || hasFalseDigest || !sameManifest {
		t.Fatalf("wrong verification was published: operation=%s backup=%s code=%s observed=%t original=%t",
			operationPhase, backupPhase, result, hasFalseDigest, sameManifest)
	}
}

func checkBackupWorkerUnknownArchive(t *testing.T, ctx context.Context, admin *pgx.Conn, store *postgres.Store, scope model.ScopeRef, operation work.ID) {
	t.Helper()
	job := findAcceptedBackupWork(t, ctx, store, scope, operation)
	fence, _, err := store.StartBackupJob(ctx, job)
	require(t, err)
	require(t, store.HoldUnknownBackupJob(ctx, job, fence))
	assertBackupWorkHeld(t, ctx, admin, scope, operation, "result-unknown", true)
}

func checkBackupWorkerStalePolicy(t *testing.T, ctx context.Context, admin *pgx.Conn, store *postgres.Store,
	scope model.ScopeRef, policy, operation work.ID,
) {
	t.Helper()
	job := findAcceptedBackupWork(t, ctx, store, scope, operation)
	_, err := admin.Exec(ctx, "UPDATE codename.backup_policies SET retention_days=retention_days+1 WHERE org_id=$1 AND id=$2",
		scope.OrganizationID, policy)
	require(t, err)
	_, _, err = store.StartBackupJob(ctx, job)
	if !errors.Is(err, errcode.WORK002) {
		t.Fatalf("worker started an archive against a changed policy: %v", err)
	}
	assertBackupWorkHeld(t, ctx, admin, scope, operation, "policy-changed", false)
}

func findAcceptedBackupWork(t *testing.T, ctx context.Context, store *postgres.Store, scope model.ScopeRef, operation work.ID) postgres.BackupJob {
	t.Helper()
	job, found, err := store.FindBackupJob(ctx, ports.DispatchNotice{DispatchRef: ports.DispatchRef{OrganizationID: scope.OrganizationID},
		OperationID: ports.OperationID(operation), Step: 1, TrustGeneration: 1}, scope.InstallationID)
	require(t, err)
	if !found {
		t.Fatal("worker did not resolve the approved backup job")
	}
	return job
}

func assertBackupWorkHeld(t *testing.T, ctx context.Context, admin *pgx.Conn, scope model.ScopeRef, operation work.ID, want string, started bool) {
	t.Helper()
	var phase, reason string
	var hasArchive, published, audited bool
	require(t, admin.QueryRow(ctx, `SELECT o.phase,o.reason,
		EXISTS(SELECT FROM codename.backups b WHERE (b.org_id,b.id)=(o.org_id,o.id)),
		EXISTS(SELECT FROM codename.backups b WHERE (b.org_id,b.id)=(o.org_id,o.id) AND b.encrypted_artifact_digest IS NOT NULL),
		EXISTS(SELECT FROM codename.audit_events a WHERE (a.org_id,a.operation_id)=(o.org_id,o.id)
		       AND a.result='denied' AND a.safe_fields->>'reason'=$3)
		FROM codename.operations o WHERE o.org_id=$1 AND o.id=$2`, scope.OrganizationID, operation, want).
		Scan(&phase, &reason, &hasArchive, &published, &audited))
	if phase != "Held" || reason != want || hasArchive != started || published || !audited {
		t.Fatalf("backup hold: phase=%s reason=%s exists=%t published=%t audit=%t", phase, reason, hasArchive, published, audited)
	}
}
