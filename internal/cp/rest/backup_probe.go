package rest

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) verifyBackupDestination(ctx context.Context, req server.VerifyBackupDestinationRequestObject) (server.VerifyBackupDestinationResponseObject, error) {
	if req.TargetId == (server.UID{}) {
		return nil, errcode.REQ001
	}
	resources := s.deps.BackupResources
	scope, err := resources.scope(ctx, model.ScopeRef{})
	if err != nil {
		return nil, hideDenied(err)
	}
	destination := work.ID(req.TargetId)
	rows, err := resources.Reader.BackupDestinations(ctx, ports.BackupResourceQuery{
		Scope: scope, ID: destination, Limit: 1, AsOf: time.Now().UTC(),
	})
	if err != nil {
		return nil, hideDenied(err)
	}
	if len(rows) != 1 {
		return nil, errcode.RES001
	}
	ports.ObserveAuditOrganization(ctx, scope.Ref().OrganizationID)
	if s.deps.BackupDestinationVerifier == nil {
		return nil, errcode.PLATFORM002
	}
	probe, err := s.deps.BackupDestinationVerifier(ctx, ports.BackupProbe{
		Organization: scope.Ref().OrganizationID, Destination: destination,
		Subject: scope.Subject().ID(), Request: ports.RequestIDFromContext(ctx), Generation: rows[0].Generation,
	})
	if err != nil {
		return nil, err
	}
	condition := server.Condition{
		Type: "StorageAccess", Status: server.ConditionStatusTrue, Reason: "ReadWriteVerified", LastTransitionTime: probe.CheckedAt,
	}
	if !probe.Reachable {
		condition.Status, condition.Reason = server.ConditionStatusFalse, "ReadWriteProbeFailed"
	}
	return server.VerifyBackupDestination200JSONResponse{CheckedAt: probe.CheckedAt, Conditions: []server.Condition{condition}}, nil
}
