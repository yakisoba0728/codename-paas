package rest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/cp/rest/internal/paging"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type EdgeServices struct {
	TailnetClaim        TailnetJoinClaim
	PrepareRouteInput   func(context.Context, ports.TenantTx, model.Action, work.ID, any) (any, error)
	TailnetReady        func(context.Context) bool
	Inventory           ports.EdgeInventory
	ConfigurationTarget func(context.Context, ports.TenantScope, model.Action, string) (work.ID, error)
	Specs               ports.EnvironmentSpecs
	Installation        work.ID
	CursorKey           work.Digest
	Clock               ports.Clock
}

func (s *strictServer) edgeScope(ctx context.Context, org, project, environment server.UID) (ports.TenantScope, error) {
	if org == (server.UID{}) {
		return ports.TenantScope{}, errcode.REQ001
	}
	return tenantScope(Principal(ctx), resourceScopeRef(s.deps.Edge.Installation, org, project, environment))
}

type edgeRow interface {
	CursorPosition() (work.ID, time.Time)
}

func edgeGet[T any](ctx context.Context, service *EdgeServices, scope ports.TenantScope, id server.UID,
	read func(context.Context, ports.EdgeQuery) ([]T, error)) (T, error) {
	var empty T
	if id == (server.UID{}) {
		return empty, errcode.REQ001
	}
	rows, err := read(ctx, ports.EdgeQuery{Scope: scope, ID: work.ID(id), Limit: 1,
		AsOf: service.Clock.Now().UTC().Truncate(time.Microsecond)})
	if err != nil {
		return empty, err
	}
	if len(rows) == 0 {
		return empty, errcode.RES001
	}
	return rows[0], nil
}

func edgePage[Row edgeRow, View any](ctx context.Context, service *EdgeServices, action model.Action, query ports.EdgeQuery,
	size *int, token *string, read func(context.Context, ports.EdgeQuery) ([]Row, error),
	view func(Row) (View, error)) ([]View, *string, error) {
	limit, err := paging.Limit(size)
	if err != nil {
		return nil, nil, err
	}
	query.AsOf = service.Clock.Now().UTC().Truncate(time.Microsecond)
	query.Limit = limit + 1
	if token != nil {
		if err := service.decodeCursor(action, &query, *token); err != nil {
			return nil, nil, err
		}
	}
	rows, err := read(ctx, query)
	if err != nil {
		return nil, nil, err
	}
	items := make([]View, 0, min(len(rows), int(limit)))
	for _, row := range rows[:min(len(rows), int(limit))] {
		item, err := view(row)
		if err != nil {
			return nil, nil, err
		}
		items = append(items, item)
	}
	if len(rows) > int(limit) {
		id, at := rows[limit-1].CursorPosition()
		return items, service.encodeCursor(action, query, id, at), nil
	}
	return items, nil, nil
}

const edgeCursorPayloadSize = 16 + len(work.ID{})

func (s *EdgeServices) cursorMAC(action model.Action, query ports.EdgeQuery, data []byte) []byte {
	mac := hmac.New(sha256.New, s.CursorKey[:])
	_, _ = mac.Write([]byte("codename/edge-inventory/v1/" + action + "\x00"))
	ref := query.Scope.Ref()
	for _, id := range []work.ID{ref.InstallationID, ref.OrganizationID, ref.ProjectID, ref.EnvironmentID,
		work.ID(query.Scope.Subject().ID()), query.Application, query.Group} {
		_, _ = mac.Write(id[:])
	}
	_, _ = mac.Write([]byte{byte(query.Scope.Subject().Kind())})
	_, _ = mac.Write(data)
	if query.Service != nil {
		_, _ = mac.Write([]byte{1})
		_, _ = mac.Write([]byte(*query.Service))
	}
	return mac.Sum(nil)
}

func (s *EdgeServices) encodeCursor(action model.Action, query ports.EdgeQuery, id work.ID, created time.Time) *string {
	data := make([]byte, 0, edgeCursorPayloadSize+sha256.Size)
	data, _ = binary.Append(data, binary.BigEndian, [2]int64{query.AsOf.UnixMicro(), created.UnixMicro()})
	data = append(data, id[:]...)
	data = append(data, s.cursorMAC(action, query, data)...)
	return new(base64.RawURLEncoding.EncodeToString(data))
}

func (s *EdgeServices) decodeCursor(action model.Action, query *ports.EdgeQuery, token string) error {
	data, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(data) != edgeCursorPayloadSize+sha256.Size ||
		!hmac.Equal(data[edgeCursorPayloadSize:], s.cursorMAC(action, *query, data[:edgeCursorPayloadSize])) {
		return errcode.REQ001
	}
	var micros [2]int64
	if _, err := binary.Decode(data[:16], binary.BigEndian, &micros); err != nil {
		return errcode.REQ001
	}
	asOf := time.UnixMicro(micros[0]).UTC()
	before := time.UnixMicro(micros[1]).UTC()
	id := work.ID(data[16:edgeCursorPayloadSize])
	if asOf.After(query.AsOf) || query.AsOf.Sub(asOf) >= 15*time.Minute || before.After(asOf) || id == (work.ID{}) {
		return errcode.REQ001
	}
	query.AsOf, query.BeforeTime, query.Before = asOf, before, id
	return nil
}

func edgeVersion(body any) (string, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return "", errcode.New(errcode.PLATFORM001, err)
	}
	return work.Digest(sha256.Sum256(data)).String(), nil
}

func edgeETag(version string) *string { return new(strconv.Quote(version)) }

func orgEdgeMetadata(org server.UID, row ports.EdgeMetadata) server.OrganizationMetadata {
	return server.OrganizationMetadata{
		Org: org, Uid: server.UID(row.ID), Name: row.Name, Generation: row.Generation,
		CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
	}
}

func edgeOperation(action string) bool {
	switch action {
	case "getRoute", "listRoute", "verifyRoute", "getTunnel", "listTunnel",
		"getProviderAccount", "listProviderAccount", "verifyProviderAccount", "getNotification", "listNotification":
		return true
	default:
		return false
	}
}

func getOrganizationEdge[Row, View any](s *strictServer, ctx context.Context, org, id server.UID,
	read func(context.Context, ports.EdgeQuery) ([]Row, error), view func(server.UID, Row) (View, error)) (View, error) {
	var empty View
	scope, err := s.edgeScope(ctx, org, server.UID{}, server.UID{})
	if err != nil {
		return empty, err
	}
	row, err := edgeGet(ctx, s.deps.Edge, scope, id, read)
	if err != nil {
		return empty, err
	}
	return view(org, row)
}
