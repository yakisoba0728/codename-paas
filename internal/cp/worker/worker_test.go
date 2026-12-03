package worker

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports"
)

type workFixture struct {
	events []string
	ref    ports.DispatchRef
	cancel context.CancelFunc
}

func (f *workFixture) NextDispatchBatch(context.Context, time.Duration) (ports.ID, []ports.DispatchRef, error) {
	f.events = append(f.events, "scan")
	return f.ref.OrganizationID, []ports.DispatchRef{f.ref}, nil
}

func (f *workFixture) PruneReceiptInbox(context.Context, ports.ID) (int64, error) {
	f.events = append(f.events, "prune")
	return 0, nil
}

func (f *workFixture) HoldUnacknowledged(context.Context, ports.ID) error {
	f.events = append(f.events, "deadline")
	return nil
}

func (f *workFixture) Dispatch(context.Context, ports.DispatchRef) error {
	f.events = append(f.events, "publish")
	f.cancel()
	return nil
}

func (*workFixture) Consume(ctx context.Context, _ ports.DispatchHandler) error {
	<-ctx.Done()
	return nil
}

func TestWorkerVerifiesInboxBeforeDeadlineAndPublication(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := &workFixture{cancel: cancel, ref: ports.DispatchRef{OrganizationID: ports.ID{1}, OutboxID: ports.ID{2}}}
	w := Worker{
		Outbox: f, Dispatcher: f, Interval: time.Second,
		Handle: func(context.Context, ports.DispatchNotice) error { return nil },
		ProcessReceipts: func(_ context.Context, org ports.ID) error {
			if org != f.ref.OrganizationID {
				t.Fatalf("unexpected receipt organization: %v", org)
			}
			f.events = append(f.events, "receipts")
			return nil
		},
	}
	if err := w.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if expected := []string{"scan", "receipts", "deadline", "publish", "prune"}; !reflect.DeepEqual(f.events, expected) {
		t.Fatalf("scan sequence: %v, want %v", f.events, expected)
	}
}
