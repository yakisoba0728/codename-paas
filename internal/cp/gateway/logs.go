package gateway

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// LogAuthority binds the grant to a live operations session. The returned
// committer verifies every signed frame and returns only durably committed ACKs.
type LogAuthority interface {
	OpenLogs(context.Context, Peer, *agentwire.DataStreamHello) (LogCommit, error)
}

type LogCommit func(context.Context, agentwire.Message) (*agentwire.LogAck, error)

func (g *Gateway) openLogs(ctx context.Context, wire agentwire.AgentReceiver) error {
	transport, ok := ctx.Value(peerKey{}).(peerTransport)
	if !ok || g.Logs == nil {
		return agentwire.Denied()
	}
	peer, err := g.authenticate(ctx, transport.cert)
	if err != nil {
		return err
	}
	s := stream{AgentReceiver: wire, transport: transport}
	message, err := receiveLogFrame(s)
	hello, ok := message.(*agentwire.DataStreamHello)
	if err != nil || !ok || len(hello.Grant) == 0 || hello.SessionId == "" || hello.Cursor == nil || !g.logSessionActive(peer, hello.SessionId) {
		return agentwire.Denied()
	}
	bounded, cancel := context.WithTimeout(ctx, checkTimeout)
	commit, err := g.Logs.OpenLogs(bounded, peer, hello)
	cancel()
	if err != nil || commit == nil {
		return agentwire.Denied()
	}
	return relayLogs(ctx, s, func(ctx context.Context, message agentwire.Message) (*agentwire.LogAck, error) {
		if !g.logSessionActive(peer, hello.SessionId) {
			return nil, agentwire.Denied()
		}
		if err := g.check(ctx, peer, hello.SessionId); err != nil {
			return nil, err
		}
		return commit(ctx, message)
	})
}

func receiveLogFrame(s stream) (agentwire.Message, error) {
	if err := s.transport.response.SetReadDeadline(time.Now().Add(checkTimeout)); err != nil {
		return nil, err
	}
	return s.Receive()
}

func relayLogs(ctx context.Context, s stream, commit LogCommit) error {
	for range agentwire.MaxLogGrantFrames {
		message, err := receiveLogFrame(s)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch message.(type) {
		case *agentwire.LogBatch, *agentwire.LogGap:
		default:
			return agentwire.Denied()
		}
		bounded, cancel := context.WithTimeout(ctx, checkTimeout)
		ack, err := commit(bounded, message)
		cancel()
		if err != nil || ack == nil || ack.Cursor == nil {
			return agentwire.Denied()
		}
		if err := s.Send(ack); err != nil {
			return err
		}
	}
	return nil
}

func (g *Gateway) bindLogSession(conn *connection, session string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if conn != nil && conn.ctx.Err() == nil && g.active[sessionIdentityOf(conn.peer)] == conn {
		conn.logSession = session
	}
}

func (g *Gateway) logSessionActive(peer Peer, session string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	conn := g.active[sessionIdentityOf(peer)]
	return conn != nil && conn.ctx.Err() == nil && conn.logSession == session &&
		conn.peer.Fingerprint == peer.Fingerprint && SameIdentity(conn.peer.Identity, peer.Identity)
}
