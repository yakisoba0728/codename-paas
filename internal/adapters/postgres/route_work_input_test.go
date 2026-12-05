package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestRouteExecutionBindsApprovedInput(t *testing.T) {
	approved := &routeExecutionInput{Generation: 3, CanonicalInput: []byte("expected-work")}
	for _, test := range []struct {
		name     string
		raw      string
		expected *routeExecutionInput
		valid    bool
	}{
		{"matching", `{"routeExecution":{"generation":3,"canonicalInput":"ZXhwZWN0ZWQtd29yaw=="}}`, approved, true},
		{"different generation", `{"routeExecution":{"generation":4,"canonicalInput":"ZXhwZWN0ZWQtd29yaw=="}}`, approved, false},
		{"different input", `{"routeExecution":{"generation":3,"canonicalInput":"b3RoZXI="}}`, approved, false},
		{"missing approval", `{}`, approved, false},
		{"unexpected approval", `{"routeExecution":{"generation":3,"canonicalInput":"ZXhwZWN0ZWQtd29yaw=="}}`, nil, false},
		{"no executable work", `{}`, nil, true},
		{"malformed approval", `{"routeExecution":`, approved, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if validRouteExecution(json.RawMessage(test.raw), test.expected) != test.valid {
				t.Fatal("라우트 승인 입력 검증 결과가 다름")
			}
		})
	}
}

func TestRouteExecutionGenerationRejectsOverflowBeforeEncoding(t *testing.T) {
	// The route plan reads the group's runtime first; this group is Docker.
	t.Cleanup(func() { routeGroupRuntime = routeGroupsKubernetes })
	routeGroupRuntime = func(context.Context, *tenantTx, []work.ID) (bool, error) { return false, nil }
	route, group := work.ID{1}, work.ID{2}
	encoded := false
	config := EdgeConfiguration{RouteWork: func(input runtime.RouteWorkInput) ([]byte, error) {
		encoded = true
		if input.Route != route || input.Group != group || !input.Remove || input.Host != "edge.example.test" {
			t.Fatal("라우트 삭제 입력의 결속이 다름")
		}
		return []byte("approved-work"), nil
	}}
	state := routePlanState{subject: sqlgen.RoutePlanSubjectRow{
		Generation: math.MaxInt64 / 8, ExposureMode: "edge", DnsMode: "manual",
		Host: "edge.example.test", SelectedGroupID: pgtype.UUID{Bytes: group, Valid: true},
	}}
	if result, err := config.manualRouteExecution(t.Context(), nil, "planRouteDelete", route, routeChangeInput{}, state); !errors.Is(err, errcode.ROUTE002) || result != nil || encoded {
		t.Fatalf("범위를 넘는 라우트 세대가 인코더에 전달됨: %v", err)
	}
	state.subject.Generation--
	result, err := config.manualRouteExecution(t.Context(), nil, "planRouteDelete", route, routeChangeInput{}, state)
	if err != nil || !encoded || result == nil || result.Generation != math.MaxInt64/8 || string(result.CanonicalInput) != "approved-work" {
		t.Fatalf("경계 안의 라우트 세대가 거부됨: %v", err)
	}
}
