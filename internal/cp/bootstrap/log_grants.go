package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/gateway"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/workcodec"
)

const logPollInterval = 5 * time.Second
const logGrantLifetime = 25 * time.Second
const maxLogSources = 256

type logTransfer struct {
	store        *postgres.Store
	installation work.ID
	sources      []ports.LogSource
	sessions     EdgeReportSessions
	sign         cpipc.LogGrantSigner
}

func validLogSources(sources []ports.LogSource) bool {
	if len(sources) == 0 || len(sources) > maxLogSources {
		return false
	}
	seen := make(map[work.ID]bool, len(sources))
	for _, source := range sources {
		if !source.Valid() || seen[source.Epoch] {
			return false
		}
		seen[source.Epoch] = true
	}
	return true
}

func (t logTransfer) pull(ctx context.Context, live ports.LogSession) ([][]byte, error) {
	if live.Installation != t.installation {
		return nil, cpipc.ErrDenied
	}
	if session, err := t.sessions(ctx, live.Organization, live.Session); err != nil || session.Ref != live.Session {
		return nil, cpipc.ErrDenied
	}
	var permitted []ports.LogSource
	for _, source := range t.sources {
		if source.Organization == live.Organization && source.Agent == live.Session.AgentID {
			permitted = append(permitted, source)
		}
	}
	if len(permitted) == 0 {
		return nil, nil
	}
	now := time.Now().UTC()
	source := permitted[(now.Unix()/int64(logPollInterval/time.Second))%int64(len(permitted))]
	offset, err := t.store.LogCursor(ctx, live, source)
	if err != nil {
		return nil, errors.Join(cpipc.ErrDenied, err)
	}
	stream, err := (id.Random{}).New()
	if err != nil {
		return nil, err
	}
	body, err := t.sign(ctx, ports.LogGrantSigning{Session: live, Source: source, Stream: stream, NextOffset: offset,
		IssuedAt: now, ExpiresAt: now.Add(logGrantLifetime)})
	if err != nil {
		return nil, err
	}
	return [][]byte{body}, nil
}

func (t logTransfer) grant(ctx context.Context, request cpipc.LogRequest) (LogScope, error) {
	grant := new(agentwire.DataStreamGrant)
	if len(request.Grant) > 4096 || agentwire.Decode(request.Grant, grant) != nil || grant.Cursor == nil ||
		grant.IssuedAt.CheckValid() != nil || grant.ExpiresAt.CheckValid() != nil {
		return LogScope{}, cpipc.ErrDenied
	}
	var permitted ports.LogSource
	for _, source := range t.sources {
		if source.Epoch == request.Epoch && source.Organization == request.Organization && source.Agent == request.Session.AgentID {
			permitted = source
			break
		}
	}
	if !permitted.Valid() {
		return LogScope{}, cpipc.ErrDenied
	}
	session, err := t.sessions(ctx, request.Organization, request.Session)
	if err != nil || session.Ref != request.Session {
		return LogScope{}, cpipc.ErrDenied
	}
	live := ports.LogSession{Installation: request.Installation, Organization: request.Organization, Session: request.Session}
	key, err := t.store.LogGrantKey(ctx, live, grant.KeyId, grant.IssuedAt.AsTime(), grant.ExpiresAt.AsTime())
	if err != nil || agentwire.VerifyLogGrantSignature(grant, key) != nil {
		return LogScope{}, errors.Join(cpipc.ErrDenied, err)
	}
	if _, err := t.store.LogCursor(ctx, live, permitted); err != nil {
		return LogScope{}, errors.Join(cpipc.ErrDenied, err)
	}
	kind := agentwire.LogRuntime
	if permitted.Kind == "build" {
		kind = agentwire.LogBuild
	}
	return LogScope{Application: permitted.Application, Service: permitted.Service, Operation: permitted.Operation,
		KeyID: session.KeyID, NodeKey: session.PublicKey, GrantKey: key, Grant: grant, Challenge: ports.SessionChallenge(session.Challenge), Kind: kind}, nil
}

func (s EdgeSigner) SignLogGrant(ctx context.Context, request ports.LogGrantSigning) ([]byte, error) {
	if s.Store == nil || s.Key == nil || request.Session.Installation != s.Installation {
		return nil, cpipc.ErrConfig
	}
	body, err := s.Store.SignLogGrant(ctx, request, s.Key.PublicKey(), func(name string) ([]byte, error) {
		ref := request.Session.Session
		grant := &agentwire.DataStreamGrant{SessionId: ref.SessionID.String(), AgentId: ref.AgentID.String(),
			TrustGeneration: uint64(ref.TrustGeneration), StreamId: request.Stream.String(), ApplicationId: request.Source.Application.String(),
			OperationId: optionalLogID(request.Source.Operation), KeyId: name, IssuedAt: workcodec.Timestamp(request.IssuedAt),
			ExpiresAt: workcodec.Timestamp(request.ExpiresAt), Cursor: &agentwire.SpoolCursor{
				SpoolEpoch: request.Source.Epoch.String(), NextOffset: request.NextOffset}}
		preimage, err := workcodec.SigningInput(grant)
		if err != nil {
			return nil, err
		}
		grant.Grant, err = s.Key.Sign(preimage)
		if err != nil {
			return nil, err
		}
		return agentwire.Encode(grant)
	})
	if errors.Is(err, errcode.AGENT003) {
		return nil, errors.Join(cpipc.ErrDenied, err)
	}
	return body, err
}

func gatewayLogGrants(pull cpipc.LogGrantPull) func(context.Context, gateway.Scope) <-chan *agentwire.DataStreamGrant {
	return func(ctx context.Context, scope gateway.Scope) <-chan *agentwire.DataStreamGrant {
		out := make(chan *agentwire.DataStreamGrant)
		go func() {
			defer close(out)
			live, err := logSessionScope(scope)
			if err != nil {
				return
			}
			ticker := time.NewTicker(logPollInterval)
			defer ticker.Stop()
			for {
				if !sendPulledGrants(ctx, live, pull, out) {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
		return out
	}
}

func sendPulledGrants(ctx context.Context, live ports.LogSession, pull cpipc.LogGrantPull, out chan<- *agentwire.DataStreamGrant) bool {
	bounded, cancel := context.WithTimeout(ctx, logPollInterval)
	defer cancel()
	grants, err := pull(bounded, live)
	if err != nil {
		return ctx.Err() == nil
	}
	for _, raw := range grants {
		grant := new(agentwire.DataStreamGrant)
		if agentwire.Decode(raw, grant) != nil {
			continue
		}
		select {
		case out <- grant:
		case <-bounded.Done():
			return ctx.Err() == nil
		}
	}
	return ctx.Err() == nil
}

func logSessionScope(scope gateway.Scope) (ports.LogSession, error) {
	install, a := work.ParseID(scope.Installation)
	org, b := work.ParseID(scope.Organization)
	agent, c := work.ParseID(scope.Agent)
	session, d := work.ParseID(scope.Session)
	return ports.LogSession{Installation: install, Organization: org, Session: ports.AgentSessionRef{
		AgentID: agent, SessionID: session, EnrollmentGeneration: work.Generation(scope.EnrollmentGeneration),
		TrustGeneration: work.Generation(scope.TrustGeneration)}}, errors.Join(a, b, c, d)
}

func configureLogTransfer(config WorkerConfig, deps WorkerDependencies, store *postgres.Store) (logTransfer, error) {
	if deps.LogGrants != nil || !validLogSources(config.LogSources) {
		return logTransfer{}, cpipc.ErrConfig
	}
	link := logTransfer{store: store, installation: config.Installation, sources: config.LogSources,
		sessions: deps.LogSessions, sign: deps.LogSigner}
	var err error
	if link.sessions == nil {
		if config.EdgeRelay == nil {
			return logTransfer{}, cpipc.ErrConfig
		}
		resolve, err := cpipc.NewRouteReportSessionClient(*config.EdgeRelay)
		if err != nil {
			return logTransfer{}, err
		}
		link.sessions = func(ctx context.Context, org work.ID, ref ports.AgentSessionRef) (ports.RouteReportSession, error) {
			return resolve(ctx, ports.RouteReportSessionRequest{Organization: org, Session: ref})
		}
	}
	if link.sign == nil {
		link.sign, err = cpipc.NewLogGrantSigner(config.Signer)
	}
	return link, err
}

// WorkerLogHandlers binds the log intake to the worker's database and independently checked sessions.
func WorkerLogHandlers(store *postgres.Store, installation work.ID, sources []ports.LogSource, sessions EdgeReportSessions,
	sign cpipc.LogGrantSigner) (cpipc.LogHandler, cpipc.LogGrantPull, error) {
	if store == nil || installation == (work.ID{}) || !validLogSources(sources) || sessions == nil || sign == nil {
		return nil, nil, cpipc.ErrConfig
	}
	transfer := logTransfer{store: store, installation: installation, sources: sources, sessions: sessions, sign: sign}
	return workerLogHandler(installation, transfer.grant, store), transfer.pull, nil
}

func GatewayLogHandlers(commit cpipc.LogHandler, pull cpipc.LogGrantPull) (gateway.LogAuthority, func(context.Context, gateway.Scope) <-chan *agentwire.DataStreamGrant) {
	return logRelay{submit: commit}, gatewayLogGrants(pull)
}
