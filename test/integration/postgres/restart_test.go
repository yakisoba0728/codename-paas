//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func testRestartOrdinals(t *testing.T, ctx context.Context, admin *pgx.Conn, dsns map[string]string) {
	t.Helper()
	fixtureID := func(tail byte) work.ID { return work.ID{6: 0x40, 8: 0x80, 15: tail} }
	subject, err := model.NewSubject(model.SubjectID(fixtureID(0xa1)), model.SubjectHuman)
	require(t, err)
	ref := model.ScopeRef{InstallationID: fixtureID(1), OrganizationID: fixtureID(0x0a),
		ProjectID: fixtureID(0xa2), EnvironmentID: fixtureID(0xa3)}
	scope, err := model.NewTenantScope(subject, work.ScopeEnvironment, ref)
	require(t, err)
	observed := postgres.RestartObservation{Application: fixtureID(0xa8), Placement: fixtureID(0xc8),
		Release: fixtureID(0xcd), Target: fixtureID(0xa5), Revision: fixtureID(0xcc), Generation: 2,
		ObservedAt: time.Now()}
	_, err = admin.Exec(ctx, `
		INSERT INTO codename.release_target_states
		  (org_id, project_id, environment_id, application_id, release_id, placement_id, target_id,
		   serving_revision_id, phase, observed_generation, observed_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'Ready',1,now())`,
		ref.OrganizationID.String(), ref.ProjectID.String(), ref.EnvironmentID.String(), observed.Application.String(),
		observed.Release.String(), observed.Placement.String(), observed.Target.String(), observed.Revision.String())
	require(t, err)

	var issued uint64
	require(t, admin.QueryRow(ctx, `SELECT issued_restart_ordinal FROM codename.placements WHERE org_id=$1 AND id=$2`,
		ref.OrganizationID.String(), observed.Placement.String()).Scan(&issued))

	api, err := postgres.Open(ctx, dsns["api"], postgres.API, 1)
	require(t, err)
	defer api.Close()
	issue := func(previous, expected uint64) error {
		return api.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			got, err := api.IssueRestartOrdinal(ctx, tx, observed.Application, observed.Placement, 1, previous)
			if err == nil && got != expected {
				t.Fatalf("발급 순번 = %d, 기대 = %d", got, expected)
			}
			return err
		})
	}
	checkRestartBlocksActiveApplication(t, ctx, admin, ref.OrganizationID, observed, issued, issue)
	require(t, issue(issued, issued+1))
	if err := issue(issued, issued+1); !errors.Is(err, errcode.PLAN003) {
		t.Fatalf("발급한 순번의 재사용 거부 실패: %v", err)
	}
	require(t, issue(issued+1, issued+2))

	worker, err := postgres.OpenWorker(ctx, dsns["worker"], ref.InstallationID, 1, time.Minute)
	require(t, err)
	defer worker.Close()
	record := func(ordinal uint64) error {
		return worker.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			report := observed
			report.Ordinal = ordinal
			return worker.RecordRestartOrdinal(ctx, tx, report)
		})
	}
	if err := record(issued + 1); !errors.Is(err, postgres.ErrNotFound) {
		t.Fatalf("폐기한 순번의 적용 거부 실패: %v", err)
	}
	require(t, record(issued+2))
	var ordinal uint64
	require(t, admin.QueryRow(ctx, `SELECT applied_restart_ordinal FROM codename.release_target_states
		WHERE org_id=$1 AND release_id=$2 AND placement_id=$3 AND target_id=$4`,
		ref.OrganizationID.String(), observed.Release.String(), observed.Placement.String(), observed.Target.String()).Scan(&ordinal))
	if ordinal != issued+2 {
		t.Fatalf("DB에 기록된 적용 순번 = %d", ordinal)
	}
}

func checkRestartBlocksActiveApplication(t *testing.T, ctx context.Context, admin *pgx.Conn, org work.ID,
	observed postgres.RestartObservation, issued uint64, issue func(uint64, uint64) error) {
	t.Helper()
	_, err := admin.Exec(ctx, `UPDATE codename.operations SET phase='Succeeded', reason=NULL, finished_at=clock_timestamp()
WHERE org_id=$1 AND subject_id=$2 AND action IN ('planAppDeploy','planAppRestart')`, org.String(), observed.Application.String())
	require(t, err)
	var active string
	require(t, admin.QueryRow(ctx, `UPDATE codename.operations SET subject_kind='Application', phase='Prepare', finished_at=NULL, release_id=$3
WHERE org_id=$1 AND id=(SELECT id FROM codename.operations
  WHERE org_id=$1 AND subject_id=$2 AND action='planAppDeploy' ORDER BY id LIMIT 1)
RETURNING id::text`, org.String(), observed.Application.String(), observed.Release.String()).Scan(&active))
	if err := issue(issued, issued+1); !errors.Is(err, errcode.RES002) || errcode.BlockingOperation(err).String() != active {
		t.Fatalf("restart while its application is deploying: %v", err)
	}
	var current uint64
	require(t, admin.QueryRow(ctx, "SELECT issued_restart_ordinal FROM codename.placements WHERE org_id=$1 AND id=$2",
		org.String(), observed.Placement.String()).Scan(&current))
	if current != issued {
		t.Fatal("blocked restart consumed an ordinal")
	}
	_, err = admin.Exec(ctx, "UPDATE codename.operations SET phase='Succeeded', finished_at=clock_timestamp() WHERE org_id=$1 AND id=$2",
		org.String(), active)
	require(t, err)
}
