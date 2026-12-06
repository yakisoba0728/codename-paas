//go:build integration

package postgres_test

import (
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

// TestFirstEnrollmentIssueAcrossASecondBoundary: the signer stamps a first
// certificate's issued_at with its clock cut to the second, after the
// issuing transaction began. When a second boundary falls between the two,
// issued_at is later than the transaction's start, which the activation
// column took as its default, and agent_certificate_activation_order refused
// the insert: the enrollment poll then failed as permission_denied
// (TestR2RegistrationProcesses/EnrollmentPoll flake). The issue still lands,
// activated at or after issued_at.
func TestFirstEnrollmentIssueAcrossASecondBoundary(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, dsn)
	run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"),
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up")
	runSQLFixture(t, ctx, admin, dsns, "seed.sql")
	server, target, id := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	_, err = admin.Exec(ctx, `INSERT INTO codename.servers (org_id,id,name,roles,network_provider) VALUES ($1,$2,'issue-boundary','{workload}','byo')`,
		enrollmentRolesOrg, server.String())
	require(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.targets (org_id,id,runtime,server_id) VALUES ($1,$2,'docker',$3)`,
		enrollmentRolesOrg, target.String(), server.String())
	require(t, err)
	mac := sha256.Sum256([]byte("enrollment-issue:" + id.String()))
	// The approval's decision and MFA evidence are not what this test reads:
	// the seed skips their foreign keys (seed.sql: user a1 is an admin of A).
	_, err = admin.Exec(ctx, `SET session_replication_role = replica`)
	require(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.enrollments (org_id,id,target_id,requested_roles,token_mac,trust_generation,expires_at,phase,
    request_approved_by,request_approved_at,csr_fingerprint)
VALUES ($1,$2,$3,'{workload}'::codename.agent_role[],$4,1,now()+interval '10 minutes','Approved','00000000-0000-4000-8000-0000000000a1',now(),$4)`,
		enrollmentRolesOrg, id.String(), target.String(), mac[:])
	require(t, err)
	_, err = admin.Exec(ctx, `SET session_replication_role = DEFAULT`)
	require(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.enrollment_token_index (org_id,enrollment_id,token_mac) VALUES ($1,$2,$3)`,
		enrollmentRolesOrg, id.String(), mac[:])
	require(t, err)
	store, err := postgres.Open(ctx, dsns["signer"], postgres.Signer, 1)
	require(t, err)
	defer store.Close()
	installation, err := work.ParseID(enrollmentRolesInstallation)
	require(t, err)
	org, err := work.ParseID(enrollmentRolesOrg)
	require(t, err)
	public, key := random32(t), random32(t)
	seal := sha256.Sum256(key)
	var issued time.Time
	err = store.InEnrollment(ctx, installation, ports.EnrollmentKey{OrganizationID: org, EnrollmentID: id}, func(tx *postgres.EnrollmentTx) error {
		row, err := tx.Read(ctx)
		if err != nil {
			return err
		}
		// The signer's clock, cut to the second, after the boundary that
		// followed the transaction's start.
		issued = time.Now().Add(time.Second).Truncate(time.Second)
		return tx.Issue(ctx, row, public, key, seal[:], postgres.AgentCertificateRow{
			Chain: []byte("chain"), Serial: random32(t)[:16], IssuedAt: issued, ExpiresAt: issued.Add(24 * time.Hour),
		})
	})
	if err != nil {
		t.Fatalf("first enrollment issued after a second boundary was refused: %v", err)
	}
	var activated time.Time
	require(t, admin.QueryRow(ctx, `SELECT activated_at FROM codename.agent_certificates WHERE org_id=$1 AND agent_id=$2`,
		enrollmentRolesOrg, id.String()).Scan(&activated))
	if activated.Before(issued) {
		t.Fatalf("certificate activated at %v, before it was issued at %v", activated, issued)
	}
	t.Log("서명자 시계가 거래 시작 뒤 초 경계를 넘어도 첫 등록 인증서가 발급 시각 이후로 활성화됨")
}

func random32(t *testing.T) []byte {
	t.Helper()
	value := make([]byte, 32)
	_, err := rand.Read(value)
	require(t, err)
	return value
}
