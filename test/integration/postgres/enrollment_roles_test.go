//go:build integration

package postgres_test

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

// seed.sql: installation 1 and its organization A.
const (
	enrollmentRolesInstallation = "00000000-0000-4000-8000-000000000001"
	enrollmentRolesOrg          = "00000000-0000-4000-8000-00000000000a"
)

// TestSignerReadsTheFirstEnrollmentOfEveryServerRole keeps the shipped enrollment of the edge and the
// dedicated builder possible (D-028, R6): the signer reads a pending first enrollment that names one role
// that its Docker server runs, the workload, edge or builder agent, and no enrollment that names two
// roles, a cluster's connector, or a role that its server does not run.
func TestSignerReadsTheFirstEnrollmentOfEveryServerRole(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, dsn)
	run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"),
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up")
	runSQLFixture(t, ctx, admin, dsns, "seed.sql")
	every, workload := newFixtureID(t), newFixtureID(t)
	for target, roles := range map[work.ID]string{every: "{workload,edge,builder}", workload: "{workload}"} {
		server := newFixtureID(t)
		_, err := admin.Exec(ctx, `INSERT INTO codename.servers (org_id,id,name,roles,network_provider) VALUES ($1,$2,$3,$4,'byo')`,
			enrollmentRolesOrg, server.String(), "roles-"+strings.ReplaceAll(strings.Trim(roles, "{}"), ",", "-"), roles)
		require(t, err)
		_, err = admin.Exec(ctx, `INSERT INTO codename.targets (org_id,id,runtime,server_id) VALUES ($1,$2,'docker',$3)`,
			enrollmentRolesOrg, target.String(), server.String())
		require(t, err)
	}
	store, err := postgres.Open(ctx, dsns["signer"], postgres.Signer, 1)
	require(t, err)
	defer store.Close()
	installation, err := work.ParseID(enrollmentRolesInstallation)
	require(t, err)
	org, err := work.ParseID(enrollmentRolesOrg)
	require(t, err)
	for _, enrollment := range []struct {
		target   work.ID
		roles    []string
		readable bool
	}{
		{every, []string{"workload"}, true},
		{every, []string{"edge"}, true},
		{every, []string{"builder"}, true},
		{every, []string{"workload", "builder"}, false},
		{every, []string{"cluster-connector"}, false},
		{workload, []string{"builder"}, false},
		{workload, []string{"edge"}, false},
	} {
		id := newFixtureID(t)
		mac := sha256.Sum256([]byte("enrollment-roles:" + id.String()))
		_, err := admin.Exec(ctx, `INSERT INTO codename.enrollments (org_id,id,target_id,requested_roles,token_mac,trust_generation,expires_at,phase)
VALUES ($1,$2,$3,$4::text[]::codename.agent_role[],$5,1,now()+interval '10 minutes','Pending')`,
			enrollmentRolesOrg, id.String(), enrollment.target.String(), enrollment.roles, mac[:])
		require(t, err)
		_, err = admin.Exec(ctx, `INSERT INTO codename.enrollment_token_index (org_id,enrollment_id,token_mac) VALUES ($1,$2,$3)`,
			enrollmentRolesOrg, id.String(), mac[:])
		require(t, err)
		var read postgres.AgentEnrollmentRow
		err = store.InEnrollment(ctx, installation, ports.EnrollmentKey{OrganizationID: org, EnrollmentID: id}, func(tx *postgres.EnrollmentTx) error {
			row, err := tx.Read(ctx)
			read = row
			return err
		})
		switch {
		case enrollment.readable && (err != nil || read.Runtime != "docker" || read.Target != enrollment.target ||
			!slices.Equal(read.Roles, enrollment.roles) || read.Phase != "Pending" || read.Trust != 1):
			t.Fatalf("the signer cannot read the %v enrollment of its server: %+v, %v", enrollment.roles, read, err)
		case !enrollment.readable && !errors.Is(err, postgres.ErrNotFound):
			t.Fatalf("the signer read the %v enrollment of a server running %v: %v", enrollment.roles, enrollment.target == every, err)
		}
	}
	t.Log("서명자는 Docker 서버가 지금 맡은 역할 하나(workload·edge·builder)를 요청한 첫 등록만 읽고, 두 역할·커넥터·서버가 맡지 않은 역할의 등록은 읽지 않음")
}
