//go:build integration

package postgres_test

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func TestDockerRuntimeSecretReservationRequiresRevisionPin(t *testing.T) {
	digest := work.Digest{0x72}
	ctx, admin, dsns := releasedOCIFixture(t, digest.String())
	installation := work.ID{6: 0x40, 8: 0x80, 15: 1}
	org, op := mustID(t, historyOrg), model.OperationID(mustID(t, historyOwn))
	worker, err := postgres.OpenWorker(ctx, dsns["worker"], installation, 2, time.Minute)
	require(t, err)
	defer worker.Close()
	key := ports.StepKey{OrganizationID: org, OperationID: op, TrustGeneration: 1}
	source, err := worker.DockerStepSource(ctx, key)
	require(t, err)
	actor, err := model.NewSubject(model.SubjectID(newFixtureID(t)), model.SubjectSystem)
	require(t, err)
	scope, err := model.NewTenantScope(actor, work.ScopeEnvironment, model.ScopeRef{InstallationID: installation,
		OrganizationID: org, ProjectID: source.Project, EnvironmentID: source.Environment})
	require(t, err)

	binding := postgres.DockerSecretBinding{Secret: newFixtureID(t), Ref: work.RuntimeSecret{Key: "APP_TOKEN", Version: newFixtureID(t)}}
	public := sha256.Sum256([]byte("reservation node fixture"))
	seedDockerRuntimeSecret(t, ctx, admin, org, source, binding, newFixtureID(t), sha256.Sum256(public[:]), public, [32]byte{})
	second := seedDockerReservationCandidates(t, ctx, admin, org, op, source)
	reserve := func() error { return worker.EnsureDockerRolloutReservations(ctx, scope, source.Application, op) }
	expectCode(t, worker.EnsureDockerRolloutReservations(ctx, scope, source.Application, model.OperationID(newFixtureID(t))), errcode.RES001)
	expectCode(t, worker.EnsureDockerRolloutReservations(ctx, scope, newFixtureID(t), op), errcode.PLAN003)
	_, err = worker.ApprovedRollout(ctx, scope, source.Application, op)
	expectCode(t, err, errcode.PLAN003)

	for _, tc := range []struct {
		name, change, restore string
	}{
		{"MissingBinding", `DELETE FROM codename.revision_secrets WHERE revision_id=$1`,
			`INSERT INTO codename.revision_secrets(org_id,project_id,environment_id,application_id,revision_id,service_id,version_id,purpose)
SELECT r.org_id,r.project_id,r.environment_id,r.application_id,r.id,s.id,v.id,'runtime'
FROM codename.revisions r JOIN codename.services s USING(org_id,project_id,environment_id,application_id)
JOIN codename.secret_versions v ON v.org_id=r.org_id AND v.id::text=r.immutable_spec->'runtimeSecretVersions'->s.id::text->>'APP_TOKEN'
WHERE r.id=$1`},
		{"MissingPerKeyPin", `UPDATE codename.revisions SET immutable_spec=immutable_spec #- ARRAY['runtimeSecretVersions',
    '00000000-0000-4000-8000-0000000000e2','APP_TOKEN'] WHERE id=$1`, ""},
		{"LiteralEnvironment", `UPDATE codename.revisions SET immutable_spec=jsonb_set(immutable_spec,'{services,service,env,APP_TOKEN}','"literal"') WHERE id=$1`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var original []byte
			require(t, admin.QueryRow(ctx, `SELECT immutable_spec FROM codename.revisions WHERE id=$1`, source.Revision).Scan(&original))
			_, err := admin.Exec(ctx, tc.change, source.Revision)
			require(t, err)
			expectCode(t, reserve(), errcode.RUN002)
			if got := reservationSlots(t, ctx, admin, org, source.Placement); len(got) != 0 {
				t.Fatalf("지원되지 않는 환경에서 슬롯을 예약했습니다: %v", got)
			}
			_, err = admin.Exec(ctx, `UPDATE codename.revisions SET immutable_spec=$2 WHERE id=$1`, source.Revision, original)
			require(t, err)
			if tc.restore != "" {
				_, err = admin.Exec(ctx, tc.restore, source.Revision)
				require(t, err)
			}
		})
	}

	// Losing the approved agent's live capability must leave the placement
	// wholly unreserved, even though the other host is available.
	_, err = admin.Exec(ctx, `UPDATE codename.agent_progress_checkpoints SET docker_workload_lease_until=now()-interval '1 second' WHERE agent_id=$1`, second)
	require(t, err)
	expectCode(t, reserve(), errcode.RUN002)
	if got := reservationSlots(t, ctx, admin, org, source.Placement); len(got) != 0 {
		t.Fatalf("두 슬롯을 배치할 수 없는데 일부를 예약했습니다: %v", got)
	}
	_, err = admin.Exec(ctx, `UPDATE codename.agent_progress_checkpoints SET docker_workload_lease_until=now()+interval '5 minutes' WHERE agent_id=$1`, second)
	require(t, err)
	require(t, reserve())
	slots := reservationSlots(t, ctx, admin, org, source.Placement)
	if len(slots) != 2 || slots[0].slot != 1 || slots[1].slot != 2 || slots[0].target == slots[1].target {
		t.Fatalf("같은 리비전의 두 슬롯에 독립 대상을 예약해야 합니다: %v", slots)
	}
	require(t, reserve())
	if again := reservationSlots(t, ctx, admin, org, source.Placement); len(again) != len(slots) || again[0] != slots[0] || again[1] != slots[1] {
		t.Fatalf("예약 재시도가 이미 배정된 슬롯이나 예약 ID를 바꿨습니다: %v → %v", slots, again)
	}
	t.Run("ServingDeficit", func(t *testing.T) {
		checkDockerReplicaServingDeficit(t, ctx, admin, dsns, scope.Ref(), source, slots)
	})
	t.Run("ApprovalContinuesOnlyWithLiveTargets", func(t *testing.T) {
		checkDockerReservationRolloutAuthority(t, ctx, admin, worker, scope, source, op, second, slots, binding.Ref.Version)
	})
	// Last: its checkpoint becomes the application's latest.
	t.Run("RetainedInstances", func(t *testing.T) {
		checkRetainedInstancesView(t, ctx, admin, dsns, scope.Ref(), source)
	})
}

func checkDockerReservationRolloutAuthority(t *testing.T, ctx context.Context, admin *pgx.Conn, worker *postgres.Store,
	scope model.TenantScope, source postgres.DockerStep, op model.OperationID, second work.ID, slots []reservedDockerSlot, version work.ID) {
	t.Helper()
	org := scope.Ref().OrganizationID
	approve := func() error {
		_, err := worker.ApprovedRollout(ctx, scope, source.Application, op)
		return err
	}
	plan, err := worker.ApprovedRollout(ctx, scope, source.Application, op)
	require(t, err)
	if len(plan.Deployments) != 1 || len(plan.Deployments[0].Targets) != 2 || plan.Deployments[0].Revision.ID != source.Revision {
		t.Fatalf("승인된 리비전에 두 슬롯이 결속되지 않았습니다: %v", plan.Deployments)
	}
	for i, target := range plan.Deployments[0].Targets {
		if target.Ref.TargetID.String() != slots[i].target || target.ResourceID.String() != slots[i].assignment {
			t.Fatalf("승인한 배포에서 예약 슬롯 %d가 바뀌었습니다: %v", i+1, target)
		}
	}
	_, err = admin.Exec(ctx, `UPDATE codename.agents SET revoked_at=clock_timestamp() WHERE (org_id,id)=($1,$2)`, org, second)
	require(t, err)
	expectCode(t, approve(), errcode.PLAN003)
	_, err = admin.Exec(ctx, `UPDATE codename.secret_versions SET revoked_at=clock_timestamp() WHERE (org_id,id)=($1,$2)`, org, version)
	require(t, err)
	expectCode(t, approve(), errcode.RUN002)
	_, err = admin.Exec(ctx, `UPDATE codename.organizations SET policy_generation=policy_generation+1 WHERE id=$1`, org)
	require(t, err)
	expectCode(t, approve(), errcode.WORK002)
	var phase, reason string
	require(t, admin.QueryRow(ctx, `SELECT phase::text,reason FROM codename.operations WHERE (org_id,id)=($1,$2)`, org, op).Scan(&phase, &reason))
	if phase != string(model.OperationHeld) || reason != string(model.ReasonPolicyChanged) {
		t.Fatalf("정책 변경 뒤 배포 작업이 보류되지 않았습니다: %s / %s", phase, reason)
	}
	expectCode(t, worker.StartAdoptableRollout(ctx, scope, source.Application, plan), errcode.WORK002)
}

func seedDockerReservationCandidates(t *testing.T, ctx context.Context, admin *pgx.Conn, org work.ID, op model.OperationID, source postgres.DockerStep) work.ID {
	t.Helper()
	server, target, agent := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	group := work.ID{6: 0x40, 8: 0x80, 15: 0xe3}
	_, err := admin.Exec(ctx, `WITH server AS (
    INSERT INTO codename.servers(org_id,id,name,roles,network_provider) VALUES ($1,$2,'replica-reservation-peer','{workload}','byo')
), target AS (
    INSERT INTO codename.targets(org_id,id,runtime,server_id) VALUES ($1,$3,'docker',$2)
), agent AS (
    INSERT INTO codename.agents(org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at)
    VALUES ($1,$4,$3,'{workload}',sha256('replica-reservation-fingerprint'),sha256('replica-reservation-seal'),1,1,now())
)
INSERT INTO codename.placement_group_targets(org_id,group_id,target_id,runtime) VALUES ($1,$5,$3,'docker')`, org, server, target, agent, group)
	require(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.agent_progress_checkpoints
    (org_id,agent_id,enrollment_generation,trust_generation,journal_instance,counter,journal_digest,active_session_id,observed_at)
VALUES ($1,$2,1,1,$3,1,sha256('replica-reservation-journal'),$4,now())`, org, agent, newFixtureID(t), newFixtureID(t))
	require(t, err)
	_, err = admin.Exec(ctx, `UPDATE codename.agent_progress_checkpoints c SET docker_workload_capable=true,docker_workload_lease_until=now()+interval '5 minutes'
WHERE c.org_id=$1 AND c.agent_id IN ($2,$3)`, org, source.Agent, agent)
	require(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.approved_docker_placement_members
    (org_id,operation_id,placement_id,group_generation,target_id,target_generation,agent_id,enrollment_generation)
SELECT $1,$2,$3,g.generation,t.id,t.generation,a.id,a.enrollment_generation
FROM codename.placement_groups g JOIN codename.placement_group_targets m ON (m.org_id,m.group_id)=(g.org_id,g.id)
JOIN codename.targets t ON (t.org_id,t.id)=(m.org_id,m.target_id) JOIN codename.agents a ON (a.org_id,a.target_id)=(t.org_id,t.id)
WHERE (g.org_id,g.id)=($1,$4)`, org, op, source.Placement, group)
	require(t, err)
	_, err = admin.Exec(ctx, `UPDATE codename.change_plans p SET sanitized_diff=jsonb_build_array(jsonb_build_object('Intent',
    jsonb_build_object('Placements',jsonb_build_object($3::text,'{}'::jsonb))))
FROM codename.operations o WHERE (o.org_id,o.id)=($1,$2) AND (p.org_id,p.id)=(o.org_id,o.plan_id)`, org, op, source.Placement.String())
	require(t, err)
	_, err = admin.Exec(ctx, `UPDATE codename.operations SET subject_kind='Application' WHERE (org_id,id)=($1,$2)`, org, op)
	require(t, err)
	_, err = admin.Exec(ctx, `UPDATE codename.placements SET desired_replicas=2 WHERE (org_id,id)=($1,$2)`, org, source.Placement)
	require(t, err)
	_, err = admin.Exec(ctx, `UPDATE codename.assignments SET retired_at=now() WHERE (org_id,id)=($1,$2)`, org, source.Assignment)
	require(t, err)
	return agent
}

type reservedDockerSlot struct {
	slot               int
	target, assignment string
}

func reservationSlots(t *testing.T, ctx context.Context, admin *pgx.Conn, org, placement work.ID) []reservedDockerSlot {
	t.Helper()
	rows, err := admin.Query(ctx, `SELECT slot,target_id::text,id::text FROM codename.assignments
WHERE (org_id,placement_id)=($1,$2) AND retired_at IS NULL ORDER BY slot`, org, placement)
	require(t, err)
	slots, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (reservedDockerSlot, error) {
		var slot reservedDockerSlot
		err := row.Scan(&slot.slot, &slot.target, &slot.assignment)
		return slot, err
	})
	require(t, err)
	return slots
}
