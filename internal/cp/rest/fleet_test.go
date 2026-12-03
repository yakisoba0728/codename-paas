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
