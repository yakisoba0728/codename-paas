package rest

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/codename-dev/codename/internal/cp/rest/middleware"
	"github.com/codename-dev/codename/internal/domain/observability"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type streamHistory struct{ source ports.CommittedStreamSource }

func streamFilter(filter observability.Filter) ports.StreamFilter {
	return ports.StreamFilter{Target: ports.StreamTarget(filter.Target), IncludeLogs: filter.IncludeLogs, From: filter.From, Until: filter.Until}
}

func (h streamHistory) Bounds(ctx context.Context, filter observability.Filter) (observability.Bounds, error) {
	bounds, err := h.source.Bounds(ctx, streamFilter(filter))
	return observability.Bounds(bounds), err
}

func (h streamHistory) Next(ctx context.Context, filter observability.Filter, after, through uint64) (observability.Item, error) {
	entry, err := h.source.Next(ctx, streamFilter(filter), after, through)
	if err != nil {
		return observability.Item{}, err
	}
	records := observability.Records{}
	target := observability.Target(entry.Target)
	switch {
	case entry.Complete:
		return observability.Item{}, observability.ErrComplete
	case entry.Lost:
		return observability.Item{}, observability.ErrRetention
	case entry.Phase != "":
		return records.Progress(entry.Position, target, entry.At, entry.Phase, nil)
	case entry.GapReason != "":
		reason := observability.UpstreamGap
		if entry.GapReason == string(observability.SpoolGap) {
			reason = observability.SpoolGap
		}
		return records.Gap(entry.Position, target, entry.At, reason)
	default:
		return records.Log(entry.Position, target, entry.At, observability.LogKind(entry.Stream), entry.Text, false)
	}
}

type streamRequestKey struct{}

func isStreamOperation(id string) bool {
	return id == "getAppLogs" || id == "streamOperation"
}

type streamPolicy struct {
	server *strictServer
	header http.Header
}

func (p streamPolicy) Authorize(ctx context.Context, scope model.TenantScope, access work.ID,
	permission observability.Permission, target observability.Target) error {
	token, err := bearer(p.header)
	if err != nil {
		return err
	}
	defer token.Destroy()
	ctx, credential, err := p.server.deps.Identity.authenticateCredential(ctx, Authorization{Bearer: token})
	if err != nil {
		return err
	}
	if credential.Principal != scope.Subject() || access != work.ID(credential.Principal.ID()) {
		return errcode.AUTH002
	}
	ctx = context.WithValue(ctx, hierarchyCredentialKey{}, credential)
	action := model.Action("streamOperation")
	if permission == observability.ReadLogs {
		action = "getAppLogs"
	}
	app := target.Application
	if err := p.server.authorizeRead(ctx, action, target.Scope, app); err != nil {
		if errors.Is(err, errcode.RES001) {
			return errcode.AUTH002
		}
		return err
	}
	if permission == observability.ReadLogs {
		if err := p.server.deps.StreamSource.CheckLogSelection(ctx, ports.StreamTarget(target)); err != nil {
			if errors.Is(err, errcode.RES001) {
				return errcode.AUTH002
			}
			return err
		}
	}
	return nil
}

func (s *strictServer) openStream(ctx context.Context, target observability.Target, request observability.Request) (*observability.Stream, error) {
	if s.deps.StreamSource == nil {
		return nil, errcode.PLATFORM001
	}
	scope, err := tenantScope(Principal(ctx), target.Scope)
	if err != nil {
		return nil, err
	}
	r, _ := ctx.Value(streamRequestKey{}).(*http.Request)
	if r == nil {
		return nil, errcode.PLATFORM001
	}
	access := streamPolicy{server: s, header: r.Header}
	key := sha256.Sum256(append([]byte("codename/observation-stream/v1/"), s.deps.HierarchyCursorKey[:]...))
	service, err := observability.NewService(observability.Source(streamHistory{source: s.deps.StreamSource}), observability.Authorizer(access), clock.Real{}, key, nil)
	if err != nil {
		return nil, err
	}
	request.Target, request.Tenant, request.AccessID = target, scope, work.ID(scope.Subject().ID())
	stream, err := service.Open(ctx, request)
	switch {
	case errors.Is(err, observability.ErrInvalidRequest):
		err = errcode.REQ001
	case errors.Is(err, observability.ErrInvalidCursor):
		err = errcode.REQ002
	case errors.Is(err, observability.ErrSource):
		err = errcode.New(errcode.PLATFORM002, err)
	}
	return stream, err
}

func (s *strictServer) getAppLogs(ctx context.Context, req server.GetAppLogsRequestObject) (server.GetAppLogsResponseObject, error) {
	r, _ := ctx.Value(streamRequestKey{}).(*http.Request)
	if r == nil {
		return nil, errcode.PLATFORM001
	}
	contentType := preferredStreamType(r.Header.Values("Accept"), true)
	if contentType == "" {
		return nil, errcode.REQ005
	}
	p := req.Params
	follow := deref(p.Follow)
	if follow && contentType != observability.NDJSONContentType {
		return nil, errcode.REQ001
	}
	target := observability.Target{Scope: s.hierarchyRef(req.OrgId, req.ProjectId, req.EnvironmentId),
		Application: work.ID(req.AppId), Release: uidValue(p.ReleaseRef), Service: deref(p.Service)}
	stream, err := s.openStream(ctx, target, observability.Request{
		From: deref(p.From), Until: deref(p.Until), Limit: deref(p.Limit), Cursor: deref(p.Cursor), Follow: follow,
	})
	if err != nil {
		return nil, err
	}
	if contentType == observability.NDJSONContentType {
		return streamResponse{ctx: ctx, stream: stream}, nil
	}
	return readLogPage(ctx, stream)
}

func (s *strictServer) streamOperation(ctx context.Context, req server.StreamOperationRequestObject) (server.StreamOperationResponseObject, error) {
	r, _ := ctx.Value(streamRequestKey{}).(*http.Request)
	if r == nil || s.deps.ReadOperation == nil {
		return nil, errcode.PLATFORM001
	}
	if preferredStreamType(r.Header.Values("Accept"), false) == "" {
		return nil, errcode.REQ005
	}
	credential := hierarchyCredential(ctx)
	view, err := s.deps.ReadOperation(ctx, credential.Principal, credential.Scope, credential.Application, work.ID(req.OperationId))
	if err != nil {
		return nil, err
	}
	p := req.Params
	target := observability.Target{Scope: view.Operation.Scope, Operation: work.ID(req.OperationId), Application: view.Application}
	if deref(p.IncludeLogs) && target.Application == (work.ID{}) {
		return nil, errcode.RES001
	}
	stream, err := s.openStream(ctx, target, observability.Request{
		IncludeLogs: deref(p.IncludeLogs), Follow: true, From: deref(p.From), Until: deref(p.Until), Limit: deref(p.Limit), Cursor: deref(p.Cursor),
	})
	return streamResponse{ctx: ctx, stream: stream}, err
}

func preferredStreamType(values []string, jsonAllowed bool) string {
	if jsonAllowed {
		return middleware.Negotiate(values, "application/json", observability.NDJSONContentType)
	}
	return middleware.Negotiate(values, observability.NDJSONContentType)
}

type streamResponse struct {
	ctx    context.Context
	stream *observability.Stream
}

func (s streamResponse) VisitGetAppLogsResponse(w http.ResponseWriter) error      { return s.write(w) }
func (s streamResponse) VisitStreamOperationResponse(w http.ResponseWriter) error { return s.write(w) }

func (s streamResponse) write(w http.ResponseWriter) error {
	controller := http.NewResponseController(w)
	w.Header().Set("Content-Type", observability.NDJSONContentType)
	w.WriteHeader(http.StatusOK)
	_ = controller.Flush()
	// The stream closes on write failure after committing headers.
	_ = s.stream.WriteNDJSON(s.ctx, func(ctx context.Context, line []byte) error {
		deadline, _ := ctx.Deadline()
		if err := controller.SetWriteDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		if _, err := w.Write(line); err != nil {
			return err
		}
		return controller.Flush()
	})
	return nil
}

func readLogPage(ctx context.Context, stream *observability.Stream) (server.GetAppLogsResponseObject, error) {
	page := server.GetAppLogs200JSONResponse{Items: []server.LogRecord{}}
	var gaps []server.GapRecord
	err := stream.WriteNDJSON(ctx, func(_ context.Context, line []byte) error {
		var header struct{ Kind, Cursor, Reason string }
		if err := json.Unmarshal(line, &header); err != nil {
			return err
		}
		if header.Cursor != "" {
			page.Cursor = &header.Cursor
		}
		switch header.Kind {
		case "log":
			var row server.LogRecord
			if err := json.Unmarshal(line, &row); err != nil {
				return err
			}
			page.Items = append(page.Items, row)
		case "gap":
			var row server.GapRecord
			if err := json.Unmarshal(line, &row); err != nil {
				return err
			}
			if len(gaps) < 64 {
				gaps = append(gaps, row)
			}
		case "end":
			switch header.Reason {
			case "revoked":
				return errcode.AUTH002
			case "unavailable", "deadline":
				return errcode.PLATFORM002
			case "limit":
				page.Truncated = true
			}
		}
		return nil
	})
	if len(gaps) != 0 {
		page.Gaps = &gaps
	}
	return page, err
}
