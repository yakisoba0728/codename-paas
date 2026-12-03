package rest

import (
	"encoding/json"
	"testing"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestFleetPlacementResponseRendersFlatConstraints(t *testing.T) {
	for _, tc := range []struct {
		name string
		body *server.PlacementExplain
		want string
	}{
		{"empty", &server.PlacementExplain{}, "{}"},
		{"labels", &server.PlacementExplain{Scheduling: &server.Scheduling{
			Require: new(map[string]string{"kubernetes.io/os": "linux"}),
		}}, `{"kubernetes.io/os":"linux"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := fleetPlacementResponse(tc.body, ports.FleetPlacementExplanation{Decision: "delegated"})
			encoded, err := json.Marshal(response.Delegation.Constraints)
			if err != nil || string(encoded) != tc.want {
				t.Fatalf("constraints = %s, err = %v, want %s", encoded, err, tc.want)
			}
		})
	}
}

func TestFleetPlacementResponseOnlyMoveHasSource(t *testing.T) {
	from := work.ID{1}
	response := fleetPlacementResponse(&server.PlacementExplain{}, ports.FleetPlacementExplanation{
		Decision: "decided",
		Slots: []ports.FleetPlacementSlot{
			{Slot: 1, Action: "keep", From: from},
			{Slot: 2, Action: "move", From: from},
		},
	})
	slots := *response.Slots
	if slots[0].FromTargetRef != nil || slots[1].FromTargetRef == nil || *slots[1].FromTargetRef != server.UID(from) {
		t.Fatalf("slot source values = %+v", slots)
	}
}
