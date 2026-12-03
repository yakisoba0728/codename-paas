package postgres

import (
	"slices"
	"testing"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestExplainDockerSlotsKeepsAssignmentsAndFillsInHostOrder(t *testing.T) {
	id := func(v byte) work.ID { return work.ID{v} }
	assigned := []sqlgen.ReadFleetPlacementSlotsRow{
		{Slot: 1, TargetID: postgresID(id(1)), ServerID: postgresID(id(9))},
		{Slot: 2, TargetID: postgresID(id(2)), ServerID: postgresID(id(3)), NeedsReplacement: true},
		{Slot: 3, TargetID: postgresID(id(3)), ServerID: postgresID(id(8))},
	}
	candidates := []ports.FleetPlacementCandidate{
		{Target: id(4), Server: id(7), Eligible: true},
		{Target: id(3), Server: id(8), Eligible: true},
		{Target: id(2), Server: id(3), Eligible: true},
		{Target: id(5), Server: id(4), Eligible: true},
		{Target: id(1), Server: id(9), Eligible: false},
	}
	got, available := explainDockerSlots(5, candidates, assigned)
	want := []ports.FleetPlacementSlot{
		{Slot: 1, Order: 1, Target: id(5), From: id(1), Action: "move"},
		{Slot: 2, Order: 2, Target: id(2), Action: "replace"},
		{Slot: 3, Order: 3, Target: id(3), Action: "keep"},
		{Slot: 4, Order: 4, Target: id(4), Action: "create"},
	}
	if available != 4 || !slices.Equal(got, want) {
		t.Fatalf("slots = %+v, available = %d", got, available)
	}
}
