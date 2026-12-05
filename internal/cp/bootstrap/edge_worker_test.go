package bootstrap

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type routeDeletionLedger struct {
	ready    *ports.RouteCompletion
	finished []ports.RouteCompletion
}

func (l *routeDeletionLedger) ReadyRouteDeletion(context.Context, ports.StepKey) (*ports.RouteCompletion, error) {
	return l.ready, nil
}

func (l *routeDeletionLedger) FinishFinalizedRoute(_ context.Context, _ ports.StepKey, ref ports.RouteCompletion) error {
	l.finished = append(l.finished, ref)
	return nil
}

// TestRouteRemovalFinalizesReceiptCommittedDuringDispatch is the removal
// delivery race: the connector's removal receipt commits after the delivery
// found no committed receipt and before it leased the step again. The step
// lease then reports a completed step, and since no other delivery of the
// step follows, this delivery must finalize the route instead of ending.
func TestRouteRemovalFinalizesReceiptCommittedDuringDispatch(t *testing.T) {
	key := ports.StepKey{OrganizationID: ports.ID{1}, OperationID: ports.OperationID{2}, Step: 1, TrustGeneration: 3}
	completion := ports.RouteCompletion{Organization: key.OrganizationID, Operation: key.OperationID, Route: work.ID{4},
		PlanDigest: work.Digest{5}, Generation: 6, Trust: key.TrustGeneration}
	var finalized []ports.RouteCompletion
	finalize := func(_ context.Context, ref ports.RouteCompletion) error {
		finalized = append(finalized, ref)
		return nil
	}

	committed := &routeDeletionLedger{ready: &completion}
	if err := settleRouteRemoval(t.Context(), committed, finalize, key, postgres.ErrAlreadyDone); err != nil {
		t.Fatalf("a removal receipt committed during dispatch ended the delivery with %v", err)
	}
	if len(finalized) != 1 || finalized[0] != completion || len(committed.finished) != 1 || committed.finished[0] != completion {
		t.Fatalf("the committed removal was not finalized: finalized=%v finished=%v", finalized, committed.finished)
	}

	// A completed step without a finalizable removal (a cancelled or Held
	// operation) still ends the delivery.
	finalized = nil
	ended := &routeDeletionLedger{}
	if err := settleRouteRemoval(t.Context(), ended, finalize, key, postgres.ErrAlreadyDone); !errors.Is(err, postgres.ErrAlreadyDone) {
		t.Fatalf("a completed step without a ready removal returned %v", err)
	}
	if len(finalized) != 0 || len(ended.finished) != 0 {
		t.Fatal("a removal that is not ready was finalized")
	}

	// A published removal waits for its receipt in the same delivery.
	var delay interface{ RetryAfter() time.Duration }
	if err := settleRouteRemoval(t.Context(), ended, finalize, key, nil); !errors.As(err, &delay) || delay.RetryAfter() != time.Second {
		t.Fatalf("a published removal returned %v instead of waiting for its receipt", err)
	}
	failed := errors.New("publish")
	if err := settleRouteRemoval(t.Context(), committed, finalize, key, failed); !errors.Is(err, failed) || len(finalized) != 0 {
		t.Fatalf("a failed dispatch returned %v and finalized %d removals", err, len(finalized))
	}
}
