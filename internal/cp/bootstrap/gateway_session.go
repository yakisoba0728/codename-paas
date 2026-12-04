package bootstrap

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"time"

	"github.com/codename-dev/codename/internal/cp/gateway"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type agentSessionCaller interface {
	Call(context.Context, cpipc.SessionVerb, cpipc.AgentRequest) ([]byte, error)
}

type gatewaySessions struct {
	client       agentSessionCaller
	installation work.ID
}

func (s gatewaySessions) Authenticate(ctx context.Context, cert *x509.Certificate) (gateway.Peer, error) {
	installation, org, agent, err := agentwire.CertificateScope(cert)
	if err != nil || installation != s.installation {
		return gateway.Peer{}, cpipc.ErrDenied
	}
	fingerprint := sha256.Sum256(cert.Raw)
	frame, err := s.client.Call(ctx, cpipc.AgentAuthenticate, cpipc.AgentRequest{
		Org: org, Agent: agent, Fingerprint: fingerprint, Frame: cert.Raw,
	})
	if err != nil {
		return gateway.Peer{}, err
	}
	const headerSize = sha256.Size + 8
	if len(frame) <= headerSize {
		return gateway.Peer{}, cpipc.ErrUnavailable
	}
	var overlap int64
	_, err = binary.Decode(frame[sha256.Size:headerSize], binary.BigEndian, &overlap)
	identity := new(agentwire.Hello)
	if err != nil || overlap < 0 || agentwire.Decode(frame[headerSize:], identity) != nil {
		return gateway.Peer{}, cpipc.ErrUnavailable
	}
	peer := gateway.Peer{Identity: identity, Fingerprint: fingerprint, ExpiresAt: cert.NotAfter, Replaces: [32]byte(frame[:sha256.Size])}
	if overlap != 0 {
		peer.RenewalCommitted = true
		peer.RenewalOverlapUntil = time.Unix(0, overlap)
	}
	return peer, nil
}

func (s gatewaySessions) Checkpoint(ctx context.Context, peer gateway.Peer, hello *agentwire.Hello, version uint32, caps []string) (*agentwire.HelloResult, error) {
	req := agentPeerRequest(peer, "")
	req.Protocol, req.Capabilities = version, caps
	return sessionCall(ctx, s.client, cpipc.AgentCheckpoint, req, hello, new(agentwire.HelloResult))
}

func (s gatewaySessions) Confirm(ctx context.Context, peer gateway.Peer, checkpoint *agentwire.HelloResult, proof *agentwire.JournalProof) (agentwire.ObservationMode, error) {
	return s.confirm(ctx, peer, checkpoint, proof, false)
}

func (s gatewaySessions) ConfirmRenewalReplay(ctx context.Context, peer gateway.Peer, checkpoint *agentwire.HelloResult, proof *agentwire.JournalProof) error {
	mode, err := s.confirm(ctx, peer, checkpoint, proof, true)
	if err != nil {
		return err
	}
	if mode != agentwire.Normal {
		return cpipc.ErrDenied
	}
	return nil
}

func (s gatewaySessions) confirm(ctx context.Context, peer gateway.Peer, checkpoint *agentwire.HelloResult, proof *agentwire.JournalProof,
	replay bool) (agentwire.ObservationMode, error) {
	req := agentPeerRequest(peer, checkpoint.SessionId)
	req.RenewalReplay = replay
	body, err := agentwire.Encode(proof)
	if err != nil {
		return 0, cpipc.ErrDenied
	}
	req.Frame = body
	req.Checkpoint, err = agentwire.Encode(checkpoint)
	if err != nil {
		return 0, cpipc.ErrDenied
	}
	out, err := s.client.Call(ctx, cpipc.AgentConfirm, req)
	if err != nil {
		return 0, err
	}
	if len(out) != 1 || agentwire.ObservationMode(out[0]) == agentwire.UnspecifiedMode {
		return 0, cpipc.ErrUnavailable
	}
	return agentwire.ObservationMode(out[0]), nil
}

func (s gatewaySessions) Check(ctx context.Context, peer gateway.Peer, _ string) error {
	_, err := s.client.Call(ctx, cpipc.AgentCheck, agentPeerRequest(peer, ""))
	return err
}

func (s gatewaySessions) CheckActiveSession(ctx context.Context, peer gateway.Peer, session string) error {
	_, err := s.client.Call(ctx, cpipc.AgentCheckActive, agentPeerRequest(peer, session))
	return err
}

func (s gatewaySessions) CloseSession(ctx context.Context, peer gateway.Peer, session string) error {
	_, err := s.client.Call(ctx, cpipc.AgentCloseSession, agentPeerRequest(peer, session))
	return err
}

func (s gatewaySessions) CheckWork(ctx context.Context, peer gateway.Peer) (bool, error) {
	result, err := s.client.Call(ctx, cpipc.AgentCheckWork, agentPeerRequest(peer, ""))
	return len(result) == 1 && result[0] == 1, err
}

func (s gatewaySessions) Lease(ctx context.Context, peer gateway.Peer, checkpoint *agentwire.HelloResult, heartbeat *agentwire.Heartbeat) (*agentwire.SessionLease, error) {
	return sessionCall(ctx, s.client, cpipc.AgentLease, agentPeerRequest(peer, checkpoint.SessionId), heartbeat, new(agentwire.SessionLease))
}

func (s gatewaySessions) LeaseRenewal(ctx context.Context, peer gateway.Peer, checkpoint *agentwire.HelloResult,
	proof *agentwire.JournalProof, heartbeat *agentwire.Heartbeat, prepared *agentwire.SessionLease) (*agentwire.SessionLease, error) {
	req := agentPeerRequest(peer, checkpoint.SessionId)
	var err error
	if prepared != nil {
		req.PreparedLease, err = agentwire.Encode(prepared)
		if err != nil {
			return nil, cpipc.ErrDenied
		}
	}
	req.Checkpoint, err = agentwire.Encode(checkpoint)
	if err != nil {
		return nil, cpipc.ErrDenied
	}
	req.JournalProof, err = agentwire.Encode(proof)
	if err != nil {
		return nil, cpipc.ErrDenied
	}
	return sessionCall(ctx, s.client, cpipc.AgentLease, req, heartbeat, new(agentwire.SessionLease))
}

func (s gatewaySessions) ClearRenewalReplay(ctx context.Context, peer gateway.Peer, session string) error {
	_, err := s.client.Call(ctx, cpipc.AgentClearRenewalReplay, agentPeerRequest(peer, session))
	return err
}

func (s gatewaySessions) RecordClusterVerification(ctx context.Context, peer gateway.Peer, session string, report *agentwire.Observation) error {
	req := agentPeerRequest(peer, session)
	var err error
	req.Frame, err = agentwire.Encode(report)
	if err != nil {
		return err
	}
	_, err = s.client.Call(ctx, cpipc.AgentClusterVerification, req)
	return err
}

func (gatewaySessions) Observe(context.Context, gateway.Scope, *agentwire.Observation) error {
	return cpipc.ErrDenied
}

func (s gatewaySessions) AwaitAck(ctx context.Context, _ gateway.Peer, scope gateway.Scope, sequence uint64) (*agentwire.ReceiptAck, error) {
	req := agentScopeRequest(scope)
	req.Sequence = sequence
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		result, err := s.client.Call(ctx, cpipc.AgentAck, req)
		if err != nil {
			return nil, err
		}
		if len(result) != 0 {
			ack := new(agentwire.ReceiptAck)
			if err := agentwire.Decode(result, ack); err != nil {
				return nil, cpipc.ErrUnavailable
			}
			return ack, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-tick.C:
		}
	}
}

func (s gatewaySessions) Work(ctx context.Context, scope gateway.Scope) <-chan *agentwire.SignedEnvelope {
	out := make(chan *agentwire.SignedEnvelope)
	go func() {
		defer close(out)
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		request := agentScopeRequest(scope)
		var last [32]byte
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				envelope, digest := s.pollWork(ctx, request, last)
				if envelope == nil {
					continue
				}
				select {
				case out <- envelope:
					last = digest
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out
}

func (s gatewaySessions) pollWork(ctx context.Context, request cpipc.AgentRequest, last work.Digest) (*agentwire.SignedEnvelope, work.Digest) {
	body, err := s.client.Call(ctx, cpipc.AgentWork, request)
	if err != nil || len(body) == 0 {
		return nil, last
	}
	digest := sha256.Sum256(body)
	if digest == last {
		return nil, last
	}
	envelope := new(agentwire.SignedEnvelope)
	if agentwire.Decode(body, envelope) != nil {
		return nil, last
	}
	return envelope, digest
}

func agentPeerRequest(peer gateway.Peer, session string) cpipc.AgentRequest {
	org, _ := work.ParseID(peer.Identity.OrgId)
	agent, _ := work.ParseID(peer.Identity.AgentId)
	sessionID, _ := work.ParseID(session)
	return cpipc.AgentRequest{Org: org, Agent: agent, Session: sessionID, Fingerprint: peer.Fingerprint, RemoteAddress: peer.RemoteAddress()}
}

func agentScopeRequest(scope gateway.Scope) cpipc.AgentRequest {
	org, _ := work.ParseID(scope.Organization)
	agent, _ := work.ParseID(scope.Agent)
	session, _ := work.ParseID(scope.Session)
	return cpipc.AgentRequest{Org: org, Agent: agent, Session: session}
}

func sessionCall[T agentwire.Message](ctx context.Context, client agentSessionCaller, verb cpipc.SessionVerb,
	req cpipc.AgentRequest, input agentwire.Message, output T) (T, error) {
	var zero T
	body, err := agentwire.Encode(input)
	if err != nil {
		return zero, cpipc.ErrDenied
	}
	req.Frame = body
	result, err := client.Call(ctx, verb, req)
	if err != nil {
		return zero, err
	}
	if verb == cpipc.AgentLease && len(result) == 0 {
		return zero, nil
	}
	if agentwire.Decode(result, output) != nil {
		return zero, cpipc.ErrUnavailable
	}
	return output, nil
}

func (s gatewaySessions) Renew(ctx context.Context, peer gateway.Peer, message *agentwire.CertificateRenewal) (*agentwire.CertificateResult, error) {
	return sessionCall(ctx, s.client, cpipc.AgentRenew, agentPeerRequest(peer, message.GetReportProof().GetSessionId()), message, new(agentwire.CertificateResult))
}

func (s gatewaySessions) BeginRotation(ctx context.Context, peer gateway.Peer, session string, req *agentwire.SealingKeyRotationRequest) (*agentwire.SealingKeyChallenge, error) {
	return sessionCall(ctx, s.client, cpipc.AgentRotationBegin, agentPeerRequest(peer, session), req, new(agentwire.SealingKeyChallenge))
}

func (s gatewaySessions) FinishRotation(ctx context.Context, peer gateway.Peer, session string, req *agentwire.SealingKeyRotation) (*agentwire.SealingKeyRotationResult, error) {
	return sessionCall(ctx, s.client, cpipc.AgentRotationFinish, agentPeerRequest(peer, session), req, new(agentwire.SealingKeyRotationResult))
}
