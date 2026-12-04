package gateway

import (
	"context"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports"
)

type quarantineFixture struct {
	incident ports.IdentityQuarantine
}

func (q *quarantineFixture) ActiveQuarantine(context.Context, ports.IdentityQuarantineRef) (ports.IdentityQuarantine, bool, error) {
	return q.incident, !q.incident.DetectedAt.IsZero(), nil
}

func (q *quarantineFixture) RecordQuarantine(_ context.Context, incident ports.IdentityQuarantine) error {
	q.incident = incident
	return nil
}

func TestGatewayConsultsQuarantineAuthorityAfterRestart(t *testing.T) {
	peer := testPeer()
	store := &quarantineFixture{incident: ports.IdentityQuarantine{Ref: quarantineRef(peer), DetectedAt: time.Now()}}
	restarted := &Gateway{Quarantine: store}
	if err := restarted.checkQuarantine(t.Context(), peer); err == nil {
		t.Fatal("gateway restart bypassed active quarantine")
	}
	store.incident = ports.IdentityQuarantine{}
	if err := restarted.checkQuarantine(t.Context(), peer); err != nil {
		t.Fatal(err)
	}
}
