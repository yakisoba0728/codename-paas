//go:build integration

package docker_test

import (
	"context"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestR2RenewalSessionAdmissionMatrix(t *testing.T) {
	f := r2RecoveryFixture(t)
	secondary := f.startSecondRenewalGateway()
	standalone := f.startStandaloneRenewalGateway()
	peer := f.activateRenewalForAdmission()

	for _, path := range []struct{ name, existing, incoming string }{
		{"same_product", f.gateway, f.gateway},
		{"other_product", f.gateway, secondary},
		{"standalone", standalone, standalone},
	} {
		t.Run(path.name, func(t *testing.T) {
			for _, state := range []string{"unacknowledged", "acknowledged", "absent"} {
				t.Run(state, func(t *testing.T) {
					for _, period := range []string{"overlap", "expired"} {
						t.Run(period, func(t *testing.T) {
							fixture := *f
							fixture.t = t
							fixture.checkRenewalAdmissionCase(peer, path.existing, path.incoming, state, period)
						})
					}
				})
			}
		})
	}
}

func (f *r2Fixture) activateRenewalForAdmission() r2Peer {
	f.t.Helper()
	peer := f.pendingRenewalPeer()
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	candidate, cp, head := f.authenticatedPeerStream(ctx, peer)
	defer func() { _ = candidate.CloseResponse() }()
	f.confirmRenewalLease(candidate, cp, head.Counter)
	closeRenewalStream(f.t, candidate)
	return peer
}

func (f *r2Fixture) checkRenewalAdmissionCase(peer r2Peer, existing, incoming, state, period string) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	f.sql("DELETE FROM agent_identity_quarantines WHERE agent_id=$1", r2Agent)
	var previous agentwire.Stream
	var old *agentwire.HelloResult
	var counter uint64
	if state != "absent" {
		wire, cp, head := f.authenticatedPeerStreamAt(ctx, peer, existing)
		previous, old, counter = wire, cp, head.Counter
		defer func() { _ = previous.CloseResponse() }()
		f.sendRenewalHeartbeat(previous, old, counter, 1, true)
		check(f.t, validateRenewalLease(previous, old.SessionId, 1))
		if state == "acknowledged" {
			f.sendRenewalHeartbeat(previous, old, counter, 2, true)
			check(f.t, validateRenewalLease(previous, old.SessionId, 2))
		}
	}
	f.sql(`UPDATE agent_certificates SET overlap_until=clock_timestamp()+make_interval(secs => $2)
WHERE agent_id=$1 AND overlap_until IS NOT NULL`, r2Agent, map[string]float64{"overlap": 25, "expired": -1}[period])
	wire, cp, head := f.authenticatedPeerStreamAt(ctx, peer, incoming)
	defer func() { _ = wire.CloseResponse() }()

	if state == "absent" || (period == "overlap" && state == "unacknowledged") {
		f.sendRenewalHeartbeat(wire, cp, head.Counter, 1, true)
		check(f.t, validateRenewalLease(wire, cp.SessionId, 1))
		f.assertSignerQuarantine(false)
		if current := f.renewalState(); current.session != cp.SessionId || current.activations != 1 {
			f.t.Fatalf("unexpected active session after reconnect: %+v", current)
		}
		closeRenewalStream(f.t, wire)
		return
	}

	f.assertRenewalStreamDenied(ctx, wire)
	if period == "overlap" {
		f.assertSignerQuarantine(false)
		f.sendRenewalHeartbeat(previous, old, counter, 3, true)
		check(f.t, validateRenewalLease(previous, old.SessionId, 3))
		if current := f.renewalState(); current.session != old.SessionId {
			f.t.Fatal("incoming stream replaced the acknowledged session")
		}
		closeRenewalStream(f.t, previous)
		return
	}

	f.assertSignerQuarantine(true)
	// On another gateway the live stream discovers the shared quarantine on its next request.
	f.sendRenewalHeartbeat(previous, old, counter, 3, true)
	f.assertRenewalStreamDenied(ctx, previous)
}

func (f *r2Fixture) assertRenewalStreamDenied(ctx context.Context, wire agentwire.Stream) {
	f.t.Helper()
	if frame, err := wire.Receive(); err == nil || ctx.Err() != nil {
		f.t.Fatalf("stream was not denied: %T, %v", frame, err)
	}
}

func TestR2StandaloneRenewalRejoinsAfterConsecutiveLeaseResponsesAreLost(t *testing.T) {
	f := r2RecoveryFixture(t)
	address := f.startStandaloneRenewalGateway()
	peer := f.activateRenewalForAdmission()
	ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
	defer cancel()
	var unread []agentwire.Stream
	for range 2 {
		wire, cp, head := f.authenticatedPeerStreamAt(ctx, peer, address)
		unread = append(unread, wire)
		defer func() { _ = wire.CloseResponse() }()
		f.sendRenewalHeartbeat(wire, cp, head.Counter, 1, true)
		f.wait("standalone signer issued an unread first lease", func() bool {
			var issued bool
			f.query(`SELECT active_session_id::text=$2 AND session_heartbeat_at IS NOT NULL AND NOT session_lease_acknowledged
FROM agent_progress_checkpoints WHERE agent_id=$1`, &issued, r2Agent, cp.SessionId)
			return issued
		})
	}
	wire, cp, head := f.authenticatedPeerStreamAt(ctx, peer, address)
	defer func() { _ = wire.CloseResponse() }()
	f.sendRenewalHeartbeat(wire, cp, head.Counter, 1, true)
	check(t, validateRenewalLease(wire, cp.SessionId, 1))
	for _, stale := range unread {
		_, _ = stale.Receive()
		f.assertRenewalStreamDenied(ctx, stale)
	}
	if current := f.renewalState(); current.session != cp.SessionId || current.activations != 1 {
		t.Fatalf("standalone reconnect did not become the only active session: %+v", current)
	}
	f.assertSignerQuarantine(false)
}
