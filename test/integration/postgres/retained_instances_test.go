//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

// checkRetainedInstancesView reads an application as the API role after its
// latest rollout checkpoint kept a failed candidate. The read lists only the
// candidate, with its ordinal and operation, which the REST view shows as the
// RetainedInstances condition (wave3 residual ruling R-4, 02 A.7).
func checkRetainedInstancesView(t *testing.T, ctx context.Context, admin *pgx.Conn, dsns map[string]string, ref model.ScopeRef,
	source postgres.DockerStep) {
	t.Helper()
	api, err := postgres.Open(ctx, dsns["api"], postgres.API, 1)
	require(t, err)
	defer api.Close()
	key := secretvalue.New(make([]byte, 32))
	defer key.Destroy()
	identity, err := postgres.NewIdentityStore(api, ref.InstallationID, key)
	require(t, err)
	read := func() ports.HierarchyRecord {
		t.Helper()
		rows, err := identity.ReadHierarchy(ctx, ports.HierarchyQuery{Scope: ref, Kind: "Application", ID: source.Application, Limit: 1})
		require(t, err)
		if len(rows) != 1 || rows[0].ID != source.Application {
			t.Fatalf("앱 조회 결과 불일치: %+v", rows)
		}
		return rows[0]
	}
	if before := read(); len(before.Retained) != 0 {
		t.Fatalf("실패 후보가 없는 체크포인트에서 잔여를 보였습니다: %+v", before.Retained)
	}

	observed := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	candidate := releases.Instance(releases.Revision{ID: source.Revision, Digest: work.Digest{0x72}}, 4)
	candidate.Operation, candidate.Candidate = newFixtureID(t), true
	stopped := releases.Instance(releases.Revision{ID: newFixtureID(t), Digest: work.Digest{0x73}}, 1)
	state := releases.State{
		Placements: map[work.ID]releases.PlacementState{source.Placement: {Targets: map[work.ID]releases.TargetState{
			source.Target: {Retained: []releases.RetainedInstance{stopped, candidate}},
		}}},
		Run: &releases.Run{Plan: releases.Plan{OperationID: candidate.Operation}, Status: releases.Unsuccessful,
			Progress: []releases.TargetProgress{{ObservedAt: observed}}},
	}
	payload, err := json.Marshal(state)
	require(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.domain_events (org_id,id,project_id,environment_id,event_type,source,occurred_at,payload)
VALUES ($1,$2,$3,$4,'example.codename.release.checkpoint',$5,$6,$7)`, ref.OrganizationID, newFixtureID(t), ref.ProjectID,
		ref.EnvironmentID, "application/"+source.Application.String(), observed, payload)
	require(t, err)

	after := read()
	want := ports.RetainedInstance{Revision: source.Revision, Operation: candidate.Operation, Ordinal: 4, HasOrdinal: true}
	if len(after.Retained) != 1 || after.Retained[0] != want || !after.RetainedAt.Equal(observed) {
		t.Fatalf("API 역할의 잔여 후보 조회 = %+v at %v, want %+v at %v", after.Retained, after.RetainedAt, want, observed)
	}
}
