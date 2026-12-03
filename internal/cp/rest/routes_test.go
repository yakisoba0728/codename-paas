package rest

import (
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestRouteStatusProjectsPendingChangeAndOwnership(t *testing.T) {
	principal, err := model.NewSubject(model.SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := model.NewTenantScope(principal, work.ScopeEnvironment, model.ScopeRef{
		InstallationID: work.ID{1}, OrganizationID: work.ID{2}, ProjectID: work.ID{3}, EnvironmentID: work.ID{4},
	})
	if err != nil {
		t.Fatal(err)
	}
	token := ports.PendingTXT{Value: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", ExpiresAt: time.Unix(1_800_000_000, 0)}
	row := ports.EdgeRoute{
		Host: "pending.example.test", Exposure: "edge", Ownership: token,
		PendingChange: "exposure-change", PendingOperation: work.ID{5}, PendingExposure: "tunnel", PendingTunnel: work.ID{6},
	}
	route, err := routeView(scope, row)
	if err != nil {
		t.Fatal(err)
	}
	status := route.Status
	if route.Spec.Exposure.Mode != "edge" || status.Phase != server.CommonPhaseProgressing ||
		status.PendingChange == nil || *status.PendingChange != "exposure-change" ||
		status.PendingOperationRef == nil || *status.PendingOperationRef != server.UID(row.PendingOperation) ||
		status.PendingExposure == nil || status.PendingExposure.Mode != "tunnel" ||
		status.PendingExposure.TunnelRef == nil || *status.PendingExposure.TunnelRef != server.UID(row.PendingTunnel) {
		t.Fatal("route status did not preserve active and pending exposure")
	}
	proof := status.OwnershipChallenge
	if proof == nil || proof.TxtName != "_codename-verify.pending.example.test" ||
		proof.TxtValue != token.Value || !proof.ExpiresAt.Equal(token.ExpiresAt) {
		t.Fatal("route status did not project the pending TXT challenge")
	}
}
