package placement

import (
	"errors"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/domain/inventory"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func candidate(host, target byte) Candidate {
	return Candidate{
		Target: inventory.Target{
			Ref:    work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{target}, AgentID: work.ID{target, 1}},
			NodeID: work.ID{host}, Capabilities: runtime.CapabilitySet{Runtime: work.RuntimeDocker, Version: "29.10.1"},
		},
		Eligible: true, Free: Capacity{CPUMillis: 1000, MemoryBytes: 2000},
	}
}

func TestResolveReservesDeterministicSlotsAndSurge(t *testing.T) {
	a, b, alternative := candidate(1, 11), candidate(2, 21), candidate(1, 12)
	req := Request{PlacementID: work.ID{3}, Runtime: work.RuntimeDocker, Replicas: 2, Demand: Capacity{100, 200}}
	snap := Snapshot{Generation: 4, Members: []Candidate{b, alternative, a}}
	plan, err := Resolve(req, snap)
	if err != nil || len(plan.Slots) != 2 || len(plan.Reservations) != 2 || plan.Slots[0].Target != a.Target.Ref ||
		plan.Slots[1].Target != b.Target.Ref || plan.Reservations[0].Temporary || plan.Reservations[1].Capacity != req.Demand {
		t.Fatalf("예약 불일치: %+v, %v", plan, err)
	}
	slices.Reverse(snap.Members)
	other, err := Resolve(req, snap)
	if err != nil || !other.Equal(plan) {
		t.Fatalf("입력 순서에 따라 계획 달라짐: %+v, %v", other, err)
	}

	snap.Assigned = []Slot{{Number: 2, HostID: a.Target.NodeID, Target: a.Target.Ref}}
	plan, err = Resolve(req, snap)
	if err != nil || plan.Slots[1] != snap.Assigned[0] || plan.Reservations[0].Temporary || !plan.Reservations[1].Temporary {
		t.Fatalf("기존 슬롯 유지 또는 추가 예약 실패: %+v, %v", plan, err)
	}
	snap.Members[0].Free = Capacity{99, 200}
	if _, err := Resolve(req, snap); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("후보 여유 부족 결과: %v", err)
	}
}

func TestResolvePinsSingleWriterAndNeverRehomesIt(t *testing.T) {
	a, b := candidate(1, 11), candidate(2, 21)
	claim := Claim{PlacementID: work.ID{3}, ID: work.ID{5}, HostID: a.Target.NodeID, TargetID: a.Target.Ref.TargetID}
	req := Request{PlacementID: work.ID{3}, Runtime: work.RuntimeDocker, Replicas: 1, SingleWriter: true, Claims: []work.ID{claim.ID}, ServerPin: a.Target.NodeID, Demand: Capacity{100, 200}}
	snap := Snapshot{Generation: 1, Members: []Candidate{b, a}, Claims: []Claim{claim}}
	plan, err := Resolve(req, snap)
	if err != nil || !slices.Equal(plan.Claims, []Claim{claim}) || plan.Slots[0].Target != a.Target.Ref {
		t.Fatalf("고정 배치 실패: %+v, %v", plan, err)
	}
	snap.Assigned = plan.Slots
	plan, err = Resolve(req, snap)
	if err != nil || len(plan.Reservations) != 0 {
		t.Fatalf("단일 writer 추가 예약 결과: %+v, %v", plan, err)
	}
	req.Demand = Capacity{200, 100}
	expanded, err := Resolve(req, snap)
	if err != nil || len(expanded.Reservations) != 1 || expanded.Reservations[0].Temporary ||
		expanded.Reservations[0].Capacity != (Capacity{100, 0}) {
		t.Fatalf("단일 writer 증설 예약 결과: %+v, %v", expanded, err)
	}
	req.PlacementID = work.ID{4}
	if _, err := Resolve(req, snap); !errors.Is(err, errcode.RES002) {
		t.Fatalf("같은 호스트의 다른 배치가 볼륨을 재사용함: %v", err)
	}
	req.PlacementID = claim.PlacementID
	snap.Members[1].Eligible = false
	if _, err := Resolve(req, snap); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("단절된 고정 호스트 결과: %v", err)
	}
	snap.Assigned = nil
	req.ServerPin = b.Target.NodeID
	if _, err := Resolve(req, snap); !errors.Is(err, errcode.RES002) {
		t.Fatalf("기존 볼륨 pin 이동 결과: %v", err)
	}
	req.Runtime = work.RuntimeKubernetes
	if _, err := Resolve(req, snap); !errors.Is(err, errcode.RUN001) {
		t.Fatalf("Kubernetes 고정 배치 결과: %v", err)
	}
}

func TestResolveRejectsInvalidSnapshots(t *testing.T) {
	member := candidate(1, 2)
	claim := work.ID{9}
	req := Request{PlacementID: work.ID{3}, Runtime: work.RuntimeDocker, Replicas: 1, ServerPin: member.Target.NodeID, Claims: []work.ID{claim}}
	cases := []struct {
		name string
		snap Snapshot
		want error
	}{
		{"zero generation", Snapshot{}, errcode.RUN002},
		{"missing member", Snapshot{Generation: 1}, errcode.RUN002},
		{"duplicate member", Snapshot{Generation: 1, Members: []Candidate{member, member}}, errcode.RES002},
		{"invalid member", Snapshot{Generation: 1, Members: []Candidate{{}}}, errcode.RUN002},
		{"invalid slot", Snapshot{Generation: 1, Members: []Candidate{member}, Assigned: []Slot{{Number: 2}}}, errcode.RES002},
		{"invalid pin", Snapshot{Generation: 1, Members: []Candidate{member}, Claims: []Claim{{}}}, errcode.RES002},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := Resolve(req, test.snap); !errors.Is(err, test.want) {
				t.Fatalf("배치 검증 결과: %v", err)
			}
		})
	}
}

func TestResolveDistinguishesUnmeasuredAndInsufficientCapacity(t *testing.T) {
	member := candidate(1, 2)
	member.Free = Capacity{}
	req := Request{PlacementID: work.ID{3}, Runtime: work.RuntimeDocker, Replicas: 1, Demand: Capacity{CPUMillis: 100}}
	snapshot := Snapshot{Generation: 1, Members: []Candidate{member}}
	if _, err := Resolve(req, snapshot); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("measured capacity shortage = %v", err)
	}
	snapshot.Members[0].CapacityUnverified = true
	result, err := Resolve(req, snapshot)
	if err != nil || len(result.Reservations) != 1 || result.Reservations[0].Capacity != req.Demand {
		t.Fatalf("unmeasured capacity did not reserve declared demand: %+v, %v", result, err)
	}
	snapshot.Members[0].Eligible = false
	if _, err := Resolve(req, snapshot); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("unmeasured capacity authorized an ineligible node: %v", err)
	}
}
