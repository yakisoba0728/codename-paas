//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func checkDockerReplicaServingDeficit(t *testing.T, ctx context.Context, admin *pgx.Conn, dsns map[string]string, scope model.ScopeRef,
	source postgres.DockerStep, slots []reservedDockerSlot) {
	t.Helper()
	api, err := postgres.Open(ctx, dsns["api"], postgres.API, 1)
	require(t, err)
	defer api.Close()
	actor, err := model.NewSubject(model.SubjectID(mustID(t, "00000000-0000-4000-8000-0000000000a1")), model.SubjectHuman)
	require(t, err)
	tenant, err := model.NewTenantScope(actor, work.ScopeEnvironment, scope)
	require(t, err)
	query := ports.FleetQuery{Scope: tenant, ID: mustID(t, slots[1].assignment), Limit: 1}
	read := func() *ports.FleetAssignmentServing {
		t.Helper()
		rows, err := api.FleetAssignments(ctx, query)
		require(t, err)
		if len(rows) != 1 || rows[0].Slot != 2 {
			t.Fatalf("요청한 두 번째 슬롯을 읽지 못했습니다: %v", rows)
		}
		return rows[0].Serving
	}
	org := scope.OrganizationID
	route, edge, edgeAgent := seedDockerReplicaServingRoute(t, ctx, admin, scope, source)
	for i, slot := range slots {
		uplink := []string{"10.254.0.11:8080", "10.254.0.12:8080"}[i]
		report, err := json.Marshal(map[string]any{
			"resource_id": source.Service,
			"docker_serving_revisions": []map[string]any{{"placement_id": source.Placement, "slot": slot.slot,
				"revision_id": source.Revision, "private_uplink": uplink}},
		})
		require(t, err)
		storeDockerObservation(t, ctx, admin, org, mustID(t, slot.target), 1, time.Now(), report)
	}
	if state := read(); state != nil {
		t.Fatalf("edge 보고서 없이 서비스 상태를 계산했습니다: %+v", state)
	}
	observed := time.Now().UTC().Truncate(time.Microsecond)
	for _, observation := range []struct {
		sequence int
		uplinks  []string
		ready    bool
		count    int
	}{{1, []string{"10.254.0.11:8080"}, false, 1}, {2, []string{"10.254.0.11:8080", "10.254.0.12:8080"}, true, 2}} {
		report, err := json.Marshal(map[string]any{"resource_id": route, "ready_edge_backends": observation.uplinks})
		require(t, err)
		seen := observed.Add(time.Duration(observation.sequence) * time.Second)
		storeDockerObservation(t, ctx, admin, org, edge, observation.sequence, seen, report)
		state := read()
		if state == nil || state.Ready != observation.ready || state.ReadyReplicas != observation.count || state.Desired != 2 || !state.ObservedAt.Equal(seen) {
			t.Fatalf("두 번째 슬롯의 edge 상태 = %+v, 준비=%t, 배치 준비 수=%d", state, observation.ready, observation.count)
		}
	}
	// A second route of the service that the edge has not reported yet must
	// not drop out of the view: the slot is served only once every route of
	// the service lists it.
	second := newFixtureID(t)
	_, err = admin.Exec(ctx, `WITH route AS (
    INSERT INTO codename.routes(org_id,project_id,environment_id,application_id,service_id,id,host,port_name,exposure_mode,dns_mode,routing_mode,selected_group_id,name)
    SELECT org_id,project_id,environment_id,application_id,service_id,$2,'serving-deficit-2.example.test',port_name,exposure_mode,dns_mode,routing_mode,selected_group_id,'serving-deficit-2'
    FROM codename.routes WHERE (org_id,id)=($1,$3) RETURNING org_id,id,host
)
INSERT INTO codename.host_reservations(host,installation_id,org_id,route_id,reservation_kind,reservation_generation)
SELECT host,$4,org_id,id,'route',1 FROM route`, org, second, route, scope.InstallationID)
	require(t, err)
	if state := read(); state != nil {
		t.Fatalf("edge가 보고하지 않은 경로를 빼고 서비스 상태를 계산했습니다: %+v", state)
	}
	report, err := json.Marshal(map[string]any{"resource_id": second, "ready_edge_backends": []string{"10.254.0.11:8080"}})
	require(t, err)
	partial := observed.Add(3 * time.Second)
	storeDockerObservation(t, ctx, admin, org, edge, 3, partial, report)
	if state := read(); state == nil || state.Ready || state.ReadyReplicas != 1 || !state.ObservedAt.Equal(observed.Add(2*time.Second)) {
		t.Fatalf("두 번째 경로가 두 번째 슬롯을 빼면 결손이어야 합니다: %+v", state)
	}
	// An edge view older than the longest SessionLease no longer backs a
	// serving claim, even with every other route fresh (ruling R-2).
	for _, age := range []struct {
		seconds int
		counted bool
	}{{31, false}, {29, true}} {
		_, err = admin.Exec(ctx, `UPDATE codename.resource_observations
SET observed_at = statement_timestamp() - make_interval(secs => $4)
WHERE (org_id,target_id,observation_seq)=($1,$2,$3)`, org, edge, 3, age.seconds)
		require(t, err)
		if state := read(); (state != nil) != age.counted {
			t.Fatalf("%d초 전 edge 보고서의 서비스 상태 = %+v, 행이 있어야 함=%t", age.seconds, state, age.counted)
		}
	}
	_, err = admin.Exec(ctx, `UPDATE codename.release_placement_states SET active_revision_id=NULL WHERE (org_id,placement_id)=($1,$2)`, org, source.Placement)
	require(t, err)
	if state := read(); state != nil {
		t.Fatalf("활성 리비전이 사라졌는데 예전 보고서로 서비스를 확인했습니다: %+v", state)
	}
	t.Run("CarryForward", func(t *testing.T) {
		checkCarriedDockerReplica(t, ctx, admin, dsns["signer"], scope, source, slots[0], route, edge, edgeAgent)
	})
}

func seedDockerReplicaServingRoute(t *testing.T, ctx context.Context, admin *pgx.Conn, ref model.ScopeRef, source postgres.DockerStep) (work.ID, work.ID, work.ID) {
	t.Helper()
	server, target, agent, route := newFixtureID(t), newFixtureID(t), newFixtureID(t), newFixtureID(t)
	group := work.ID{6: 0x40, 8: 0x80, 15: 0xe3}
	org := ref.OrganizationID
	_, err := admin.Exec(ctx, `WITH server AS (
    INSERT INTO codename.servers(org_id,id,name,roles,network_provider) VALUES ($1,$2,'serving-deficit-edge','{edge}','byo')
), target AS (
    INSERT INTO codename.targets(org_id,id,runtime,server_id) VALUES ($1,$3,'docker',$2)
), agent AS (
    INSERT INTO codename.agents(org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at)
    VALUES ($1,$4,$3,'{edge}',sha256('serving-deficit-key'),sha256('serving-deficit-seal'),1,1,now())
)
UPDATE codename.placement_groups SET edge_server_id=$2 WHERE (org_id,id)=($1,$5)`, org, server, target, agent, group)
	require(t, err)
	_, err = admin.Exec(ctx, `WITH route AS (
    INSERT INTO codename.routes(org_id,project_id,environment_id,application_id,service_id,id,host,port_name,exposure_mode,dns_mode,routing_mode,selected_group_id,name)
    VALUES($1,$2,$3,$4,$5,$6,'serving-deficit.example.test','http','edge','manual','single',$7,'serving-deficit') RETURNING org_id,id,host
)
INSERT INTO codename.host_reservations(host,installation_id,org_id,route_id,reservation_kind,reservation_generation)
SELECT host,$8,org_id,id,'route',1 FROM route`, org, ref.ProjectID, ref.EnvironmentID, source.Application, source.Service, route, group, ref.InstallationID)
	require(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.release_placement_states
    (org_id,project_id,environment_id,application_id,placement_id,active_revision_id)
VALUES ($1,$2,$3,$4,$5,$6)`, org, ref.ProjectID, ref.EnvironmentID, source.Application, source.Placement, source.Revision)
	require(t, err)
	return route, target, agent
}

// These observations are the rows written after report verification. The
// test exercises the fleet projection over those rows as the API role.
func storeDockerObservation(t *testing.T, ctx context.Context, admin *pgx.Conn, org, target work.ID, sequence int, observed time.Time, report []byte) {
	t.Helper()
	_, err := admin.Exec(ctx, `INSERT INTO codename.resource_observations
    (org_id,target_id,agent_id,observation_seq,observed_at,trust_generation,observation,report_counter,report_content_digest,
     report_digest,report_signing_bytes,report_key_id,report_signature)
SELECT a.org_id,a.target_id,a.id,$3,$4,a.trust_generation,$5::jsonb,$3,sha256($6),sha256($6),$6,'fixture',decode(repeat('00',64),'hex')
FROM codename.agents a WHERE (a.org_id,a.target_id)=($1,$2)`, org, target, sequence, observed, report, report)
	require(t, err)
}

func checkCarriedDockerReplica(t *testing.T, ctx context.Context, admin *pgx.Conn, signerDSN string, ref model.ScopeRef,
	source postgres.DockerStep, slot reservedDockerSlot, route, edge, agent work.ID) {
	t.Helper()
	signer, err := postgres.Open(ctx, signerDSN, postgres.Signer, 1)
	require(t, err)
	defer signer.Close()
	insertSignedRecordForAgent(t, ctx, admin, signedRecord{operation: historyEarlier, resource: route.String(), role: "edge", action: "ApplyRoute",
		step: 2, input: "previous edge configuration", generation: 1, fence: 1, trust: 1, enrollment: 1, receipt: "Completed"}, edge.String(), agent.String())
	key := ports.StepKey{OrganizationID: ref.OrganizationID, OperationID: ports.OperationID(mustID(t, historyOwn)), Step: 6, TrustGeneration: 1}
	evidence := postgres.ManagedStepEvidence{Placement: source.Placement, Slot: 2,
		Shift: postgres.DockerRouteShift{ID: route, Target: edge, Agent: agent, Step: key.Step}}
	read := func() postgres.CarriedRoute {
		t.Helper()
		var carried postgres.CarriedRoute
		require(t, signer.InSigningStep(ctx, ref.InstallationID, key, func(tx *postgres.SigningStepTx) error {
			var err error
			carried, err = tx.CarriedDockerRoute(ctx, evidence)
			return err
		}))
		if !carried.Found || carried.Prior.Step != 2 || string(carried.Prior.Receipt.Input) != "previous edge configuration" {
			t.Fatalf("해당 edge에서 완료된 경로를 이어받지 못했습니다: %+v", carried)
		}
		return carried
	}
	carried := read()
	if len(carried.Slots) != 1 || carried.Slots[0].Target.String() != slot.target || carried.Slots[0].Server == (work.ID{}) {
		t.Fatalf("두 번째 슬롯의 전환에서 첫 슬롯만 이어받아야 합니다: %v", carried.Slots)
	}
	_, err = admin.Exec(ctx, `UPDATE codename.servers SET decommissioned_at=clock_timestamp() WHERE (org_id,id)=($1,$2)`,
		ref.OrganizationID, carried.Slots[0].Server)
	require(t, err)
	if carried := read(); len(carried.Slots) != 0 {
		t.Fatalf("폐기된 호스트의 백엔드를 이어받았습니다: %v", carried.Slots)
	}
}
