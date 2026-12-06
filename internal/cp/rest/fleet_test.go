package rest

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestFleetCursorBindsActorScopeOperationAndFilters(t *testing.T) {
	now := time.Unix(1000, 0)
	f := Fleet{CursorKey: work.Digest{1}, Now: func() time.Time { return now }}
	principal, err := model.NewSubject(model.SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	ref := model.ScopeRef{InstallationID: work.ID{2}, OrganizationID: work.ID{3}}
	scope, err := model.NewTenantScope(principal, work.ScopeOrganization, ref)
	if err != nil {
		t.Fatal(err)
	}

	input := ports.FleetQuery{Scope: scope, Group: work.ID{4}, Role: "workload"}
	id := work.ID{5}
	token := f.encodeCursor("listServer", input, id)
	if got, err := f.decodeCursor("listServer", input, token); err != nil || got != id {
		t.Fatalf("cursor round trip = %v, %v", got, err)
	}
	otherScope, err := model.NewTenantScope(principal, work.ScopeOrganization,
		model.ScopeRef{InstallationID: ref.InstallationID, OrganizationID: work.ID{6}})
	if err != nil {
		t.Fatal(err)
	}
	otherActor, err := model.NewSubject(model.SubjectID{7}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	otherActorScope, err := model.NewTenantScope(otherActor, work.ScopeOrganization, ref)
	if err != nil {
		t.Fatal(err)
	}
	for _, sample := range []struct {
		name, action string
		change       func(*ports.FleetQuery)
	}{
		{"organization", "listServer", func(q *ports.FleetQuery) { q.Scope = otherScope }},
		{"actor", "listServer", func(q *ports.FleetQuery) { q.Scope = otherActorScope }},
		{"operation", "listAgent", func(_ *ports.FleetQuery) {}},
		{"filter", "listServer", func(q *ports.FleetQuery) { q.Role = "edge" }},
	} {
		t.Run(sample.name, func(t *testing.T) {
			query := input
			sample.change(&query)
			if _, err := f.decodeCursor(model.Action(sample.action), query, token); !errors.Is(err, errcode.REQ002) {
				t.Fatalf("changed cursor binding accepted: %v", err)
			}
		})
	}
	now = now.Add(15 * time.Minute)
	if _, err := f.decodeCursor("listServer", input, token); !errors.Is(err, errcode.REQ002) {
		t.Fatalf("expired cursor accepted: %v", err)
	}
}

// A routed Docker slot shows the edge's signed view. An excluded backend is a
// deficit of its placement; without an edge report the view claims nothing.
func TestFleetAssignmentShowsEdgeDeficit(t *testing.T) {
	principal, err := model.NewSubject(model.SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := model.NewTenantScope(principal, work.ScopeEnvironment,
		model.ScopeRef{InstallationID: work.ID{2}, OrganizationID: work.ID{3}, ProjectID: work.ID{4}, EnvironmentID: work.ID{5}})
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Unix(2000, 0).UTC()
	row := ports.FleetAssignment{FleetObject: ports.FleetObject{ID: work.ID{6}}, Slot: 1, Observed: &observed}
	if view := fleetAssignmentView(scope, row); len(view.Status.Conditions) != 0 || view.Status.Phase != "Reconciled" {
		t.Fatalf("an unreported slot showed %v %v", view.Status.Phase, view.Status.Conditions)
	}
	row.Serving = &ports.FleetAssignmentServing{Ready: false, ReadyReplicas: 1, Desired: 2, ObservedAt: observed}
	view := fleetAssignmentView(scope, row)
	if view.Status.Phase != "Degraded" || len(view.Status.Conditions) != 1 {
		t.Fatalf("an excluded slot showed %v %v", view.Status.Phase, view.Status.Conditions)
	}
	condition := view.Status.Conditions[0]
	if condition.Type != "Ready" || condition.Status != "False" || condition.Reason != "EdgeExcluded" ||
		!condition.LastTransitionTime.Equal(observed) || condition.Message == nil || *condition.Message != "edge serves 1 of 2 desired replicas" {
		t.Fatalf("the deficit condition is %+v", condition)
	}
	row.Serving.Ready, row.Serving.ReadyReplicas = true, 2
	view = fleetAssignmentView(scope, row)
	if view.Status.Phase != "Reconciled" || view.Status.Conditions[0].Status != "True" || view.Status.Conditions[0].Reason != "EdgeServing" {
		t.Fatalf("a served slot showed %v %+v", view.Status.Phase, view.Status.Conditions)
	}
	retired := observed.Add(time.Minute)
	row.Retired = &retired
	if view := fleetAssignmentView(scope, row); view.Status.Phase != "Decommissioned" || len(view.Status.Conditions) != 0 {
		t.Fatalf("a retired slot showed %v %v", view.Status.Phase, view.Status.Conditions)
	}
}
