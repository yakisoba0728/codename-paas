package gateway

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports"
)

type quarantineFixture struct {
	incident ports.IdentityQuarantine
	writeErr error
}

func (q *quarantineFixture) ActiveQuarantine(context.Context, ports.IdentityQuarantineRef) (ports.IdentityQuarantine, bool, error) {
	return q.incident, !q.incident.DetectedAt.IsZero(), nil
}

func (q *quarantineFixture) RecordQuarantine(_ context.Context, incident ports.IdentityQuarantine) error {
	if q.writeErr != nil {
		return q.writeErr
	}
	q.incident = incident
	return nil
}

func TestGatewayConsultsQuarantineAuthorityAfterRestart(t *testing.T) {
	store := &quarantineFixture{writeErr: errors.New("storage unavailable")}
	g := &Gateway{Quarantine: store}
	first := testPeer()
	first.remote = connectionAddress("192.0.2.1:1234")
	second := testPeer()
	second.remote = connectionAddress("[2001:db8::1]:5678")
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	conn, err := g.reserve(ctx, first, stop)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.reserve(t.Context(), second, func() {}); err == nil || ctx.Err() == nil {
		t.Fatal("duplicate session was allowed to remain active")
	}
	g.release(conn)
	store.writeErr = nil
	if _, err := g.reserve(t.Context(), first, func() {}); err == nil {
		t.Fatal("duplicate session was allowed before confirmation")
	}
	if store.incident.Previous.Address != first.remote || store.incident.New.Address != second.remote {
		t.Fatalf("authority received wrong connection evidence: %+v", store.incident)
	}
	restarted := &Gateway{Quarantine: store}
	if _, err := restarted.reserve(t.Context(), first, func() {}); err == nil {
		t.Fatal("gateway restart bypassed active quarantine")
	}
	// Model the authoritative state after the operator's approval commits.
	store.incident = ports.IdentityQuarantine{}
	if _, err := restarted.reserve(t.Context(), first, func() {}); err != nil {
		t.Fatal(err)
	}
}

func TestGatewayQuarantinesAcknowledgedRenewalDuplicateDuringOverlap(t *testing.T) {
	store := new(quarantineFixture)
	g := &Gateway{Quarantine: store}
	peer := testPeer()
	peer.RenewalCommitted = true
	peer.RenewalOverlapUntil = time.Now().Add(time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	conn, err := g.reserve(ctx, peer, cancel)
	if err != nil {
		t.Fatal(err)
	}
	conn.leaseAcknowledged.Store(true)
	if _, err := g.reserve(t.Context(), peer, func() {}); err == nil || ctx.Err() == nil || store.incident.DetectedAt.IsZero() {
		t.Fatal("a duplicate of an acknowledged renewal stream was not quarantined")
	}
}
