package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) getNotification(ctx context.Context, req server.GetNotificationRequestObject) (server.GetNotificationResponseObject, error) {
	scope, err := s.edgeScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	row, err := edgeGet(ctx, s.deps.Edge, scope, req.NotificationId, s.deps.Edge.Inventory.Notifications)
	if err != nil {
		return nil, err
	}
	body, err := notificationView(row)
	if err != nil {
		return nil, err
	}
	version, err := edgeVersion(body)
	return server.GetNotification200JSONResponse{Body: body, Headers: server.GetNotification200ResponseHeaders{
		ETag: edgeETag(version),
	}}, err
}

func (s *strictServer) listNotification(ctx context.Context, req server.ListNotificationRequestObject) (server.ListNotificationResponseObject, error) {
	scope, err := s.edgeScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	items, next, err := edgePage(ctx, s.deps.Edge, "listNotification", ports.EdgeQuery{Scope: scope},
		req.Params.PageSize, req.Params.PageToken, s.deps.Edge.Inventory.Notifications, notificationView)
	return server.ListNotification200JSONResponse{Items: items, NextPageToken: next}, err
}

func notificationView(row ports.EdgeNotification) (server.NotificationSummary, error) {
	body := server.NotificationSummary{
		Uid: server.UID(row.ID), Name: row.Name, EventTypes: row.EventTypes, LastDeliveryAt: row.LastDelivery,
	}
	if row.Outcome != "" {
		body.LastDeliveryStatus = new(server.NotificationSummaryLastDeliveryStatus(row.Outcome))
	}
	return body, nil
}
