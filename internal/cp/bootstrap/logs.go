package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"math"
	"time"

	"github.com/codename-dev/codename/internal/cp/gateway"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type LogScope struct {
	Application, Service, Operation ports.ID
	KeyID                           string
	NodeKey, GrantKey               ed25519.PublicKey
	Grant                           *agentwire.DataStreamGrant
	Challenge                       ports.SessionChallenge
	Kind                            agentwire.LogStreamKind
}

// LogGrantResolver validates an unexpired grant against the current operations
// session, revocation state and authorized log source on every page.
type LogGrantResolver func(context.Context, cpipc.LogRequest) (LogScope, error)

type logRelay struct{ submit cpipc.LogHandler }

func NewLogRelay(endpoint cpipc.Endpoint) (gateway.LogAuthority, error) {
	submit, err := cpipc.NewLogClient(endpoint)
	if err != nil {
		return nil, err
	}
	return logRelay{submit}, nil
}

func (r logRelay) OpenLogs(_ context.Context, peer gateway.Peer, hello *agentwire.DataStreamHello) (gateway.LogCommit, error) {
	request, err := logRequest(peer, hello)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, frame agentwire.Message) (*agentwire.LogAck, error) {
		page := request
		_, page.Gap = frame.(*agentwire.LogGap)
		var err error
		page.Frame, err = agentwire.Encode(frame)
		if err != nil {
			return nil, agentwire.Denied()
		}
		next, err := r.submit(ctx, page)
		if err != nil {
			return nil, err
		}
		return &agentwire.LogAck{Cursor: &agentwire.SpoolCursor{
			SpoolEpoch: page.Epoch.String(), NextOffset: next,
		}}, nil
	}, nil
}

func logRequest(peer gateway.Peer, hello *agentwire.DataStreamHello) (cpipc.LogRequest, error) {
	if peer.Identity == nil || hello == nil || hello.Cursor == nil || len(hello.Grant) == 0 {
		return cpipc.LogRequest{}, agentwire.Denied()
	}
	h := peer.Identity
	installation, a := work.ParseID(h.InstallationId)
	org, b := work.ParseID(h.OrgId)
	agent, c := work.ParseID(h.AgentId)
	session, d := work.ParseID(hello.SessionId)
	epoch, e := work.ParseID(hello.Cursor.SpoolEpoch)
	if a != nil || b != nil || c != nil || d != nil || e != nil {
		return cpipc.LogRequest{}, agentwire.Denied()
	}
	return cpipc.LogRequest{Installation: installation, Organization: org, Epoch: epoch, Grant: hello.Grant,
		Session: ports.AgentSessionRef{SessionID: session, AgentID: agent,
			EnrollmentGeneration: work.Generation(h.EnrollmentGeneration), TrustGeneration: work.Generation(h.TrustGeneration)}}, nil
}

type logStore interface {
	CommitLogPage(context.Context, ports.LogPage) error
}

func workerLogHandler(installation ports.ID, grants LogGrantResolver, store logStore) cpipc.LogHandler {
	return func(ctx context.Context, request cpipc.LogRequest) (uint64, error) {
		if request.Installation != installation || request.Epoch == (ports.ID{}) || len(request.Grant) == 0 {
			return 0, cpipc.ErrDenied
		}
		scope, err := grants(ctx, request)
		if err != nil || !validLogGrant(scope, request, time.Now()) {
			return 0, cpipc.ErrDenied
		}
		var message agentwire.Message = new(agentwire.LogBatch)
		if request.Gap {
			message = new(agentwire.LogGap)
		}
		if err := agentwire.Decode(request.Frame, message); err != nil {
			return 0, cpipc.ErrDenied
		}
		if err := agentwire.VerifyLogSignature(message, scope.NodeKey, request.Session.AgentID.String(),
			request.Session.SessionID.String(), scope.KeyID, scope.Challenge[:]); err != nil {
			return 0, cpipc.ErrDenied
		}
		page, err := verifiedLogPage(request, scope, message)
		if err != nil {
			return 0, err
		}
		if err := store.CommitLogPage(ctx, page); err != nil {
			return 0, err
		}
		return logWireOffset(page.End), nil
	}
}

func validLogGrant(scope LogScope, request cpipc.LogRequest, now time.Time) bool {
	grant := scope.Grant
	if grant == nil || grant.Cursor == nil || grant.Cursor.NextOffset > math.MaxInt64 ||
		grant.Cursor.SpoolEpoch != request.Epoch.String() || grant.SessionId != request.Session.SessionID.String() ||
		grant.AgentId != request.Session.AgentID.String() || grant.TrustGeneration != uint64(request.Session.TrustGeneration) ||
		grant.ApplicationId != scope.Application.String() || scope.Application == (ports.ID{}) ||
		grant.OperationId != optionalLogID(scope.Operation) || grant.StreamId == "" || grant.KeyId == "" ||
		grant.IssuedAt.CheckValid() != nil || grant.ExpiresAt.CheckValid() != nil ||
		!logGrantMatches(grant, request.Grant) {
		return false
	}
	start, end := grant.IssuedAt.AsTime(), grant.ExpiresAt.AsTime()
	return !start.After(now) && end.After(now) && end.Sub(start) <= time.Minute &&
		agentwire.VerifyLogGrantSignature(grant, scope.GrantKey) == nil
}

func logGrantMatches(grant *agentwire.DataStreamGrant, supplied []byte) bool {
	encoded, err := agentwire.Encode(grant)
	return err == nil && bytes.Equal(encoded, supplied)
}

func verifiedLogPage(request cpipc.LogRequest, source LogScope, frame agentwire.Message) (ports.LogPage, error) {
	page := ports.LogPage{
		Organization: request.Organization, Agent: request.Session.AgentID, Epoch: request.Epoch,
		TrustGeneration: request.Session.TrustGeneration,
	}
	switch message := frame.(type) {
	case *agentwire.LogBatch:
		if err := parseLogBatch(&page, message, source); err != nil {
			return ports.LogPage{}, err
		}
	case *agentwire.LogGap:
		if message.SpoolEpoch != page.Epoch.String() || message.EndOffset > math.MaxInt64 || message.StartOffset >= message.EndOffset {
			return ports.LogPage{}, cpipc.ErrDenied
		}
		page.Start, page.End = signedLogOffset(message.StartOffset), signedLogOffset(message.EndOffset)
		switch message.Reason {
		case agentwire.LogCapacity:
			page.GapReason = "spool-limit"
		case agentwire.LogRetention:
			page.GapReason = "retention"
		case agentwire.LogStorage:
			page.GapReason = "storage-failure"
		case agentwire.LogGapUnspecified:
			return ports.LogPage{}, cpipc.ErrDenied
		default:
			return ports.LogPage{}, cpipc.ErrDenied
		}
	default:
		return ports.LogPage{}, cpipc.ErrDenied
	}
	if page.Start < signedLogOffset(source.Grant.Cursor.NextOffset) {
		return ports.LogPage{}, cpipc.ErrDenied
	}
	return page, nil
}

func parseLogBatch(page *ports.LogPage, batch *agentwire.LogBatch, source LogScope) error {
	count := len(batch.Entries)
	if batch.Cursor == nil || batch.Cursor.SpoolEpoch != page.Epoch.String() ||
		count == 0 || count > ports.MaxLogPageEntries || batch.Cursor.NextOffset > math.MaxInt64-uint64(count) {
		return cpipc.ErrDenied
	}
	var kind string
	switch source.Kind {
	case agentwire.LogBuild:
		kind = "build"
	case agentwire.LogRuntime:
		kind = "runtime"
	case agentwire.LogKindUnspecified:
		return cpipc.ErrDenied
	default:
		return cpipc.ErrDenied
	}
	page.Start, page.End = signedLogOffset(batch.Cursor.NextOffset), signedLogOffset(batch.Cursor.NextOffset)+int64(count)
	for i, entry := range batch.Entries {
		if entry == nil || entry.Offset != batch.Cursor.NextOffset+uint64(i) || entry.Kind != source.Kind ||
			entry.ApplicationId != source.Application.String() || entry.ServiceId != optionalLogID(source.Service) ||
			entry.OperationId != optionalLogID(source.Operation) || entry.ObservedAt.CheckValid() != nil {
			return cpipc.ErrDenied
		}
		page.Entries = append(page.Entries, ports.LogLine{
			Application: source.Application, Service: source.Service, Operation: source.Operation, Kind: kind,
			ObservedAt: entry.ObservedAt.AsTime(), SafeText: (redact.Redactor{}).Text(entry.SafeText, ports.MaxLogTextBytes),
		})
	}
	return nil
}

func optionalLogID(id ports.ID) string {
	if id == (ports.ID{}) {
		return ""
	}
	return id.String()
}

func signedLogOffset(offset uint64) int64 {
	if offset > math.MaxInt64 {
		return -1
	}
	return int64(offset)
}

func logWireOffset(offset int64) uint64 {
	if offset < 0 {
		return 0
	}
	return uint64(offset)
}
