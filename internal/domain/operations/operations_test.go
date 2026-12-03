package operations

import (
	"cmp"
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

type handlerCase struct {
	name       string
	acquireErr error
	renewErr   error
	executeErr error
}

type leasesFixture struct {
	acquireErr error
	renewErr   error
	renewed    bool
	completed  ports.LeaseFence
}

func (f *leasesFixture) Acquire(_ context.Context, key ports.StepKey) (ports.LeaseFence, error) {
	return ports.LeaseFence{Key: key, Token: 1, Attempt: 1, ExpiresAt: time.Now().Add(time.Minute)}, f.acquireErr
}

func (f *leasesFixture) Renew(_ context.Context, fence ports.LeaseFence) (ports.LeaseFence, error) {
	f.renewed = true
	fence.ExpiresAt = fence.ExpiresAt.Add(time.Minute)
	return fence, f.renewErr
}

func (f *leasesFixture) Complete(_ context.Context, fence ports.LeaseFence, _ ports.StepReceipt) error {
	f.completed = fence
	return nil
}

func TestStepHandlerUsesRefreshedFence(t *testing.T) {
	for _, tc := range []handlerCase{
		{name: "complete"},
		{name: "acquire failure", acquireErr: errcode.WORK003},
		{name: "lost lease", renewErr: errcode.AGENT003},
		{name: "effect failure", executeErr: errcode.PLATFORM002},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { ensureHandlerOutcome(t, tc) })
		})
	}
	if err := (StepHandler{}).Handle(t.Context(), ports.DispatchNotice{}); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("invalid handler: %v", err)
	}
}

func ensureHandlerOutcome(t *testing.T, tc handlerCase) {
	t.Helper()
	f := &leasesFixture{acquireErr: tc.acquireErr, renewErr: tc.renewErr}
	holder, org := ports.ID{1}, ports.ID{2}
	var issued ports.LeaseFence
	h := StepHandler{
		Leases: f, HolderID: holder, RenewEvery: time.Second,
		Execute: func(ctx context.Context, fence ports.LeaseFence) (ports.StepReceipt, error) {
			issued = fence
			timer := time.NewTimer(1500 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ports.StepReceipt{}, ctx.Err()
			case <-timer.C:
				return ports.StepReceipt{}, tc.executeErr
			}
		},
	}
	expect := cmp.Or(tc.acquireErr, tc.renewErr, tc.executeErr)
	err := h.Handle(t.Context(), ports.DispatchNotice{DispatchRef: ports.DispatchRef{OrganizationID: org}})
	if !errors.Is(err, expect) {
		t.Fatalf("handler error=%v want=%v", err, expect)
	}
	if expect == nil && (!f.renewed || !f.completed.ExpiresAt.After(issued.ExpiresAt) ||
		f.completed.Key.HolderID != holder || f.completed.Key.OrganizationID != org) {
		t.Fatalf("completion failed to use a renewed scoped lease: %+v", f.completed)
	}
	if expect != nil && f.completed != (ports.LeaseFence{}) {
		t.Fatal("failed execution advanced work")
	}
}

type receiptFixture struct {
	tx  ports.TenantTx
	err error
}

func (f receiptFixture) WithReceipt(ctx context.Context, _ ports.TenantScope, process func(context.Context, ports.TenantTx, []byte) error) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	err := process(ctx, f.tx, []byte("signed receipt"))
	return err == nil, err
}

type receiptTx struct {
	ports.TenantTx
	err   error
	calls int
}

func (tx *receiptTx) RecordNodeReceipt(context.Context, ports.LeaseFence, ports.StepReceipt, ports.VerifiedReport,
	ports.ID, string, uint64, uint64, string, []byte, []byte) error {
	tx.calls++
	return tx.err
}

type verifierFixture struct{ err error }

func (f verifierFixture) VerifyReceipt(context.Context, ports.ID, []byte) (VerifiedReceipt, error) {
	return VerifiedReceipt{}, f.err
}

func TestReceiptProcessorFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		verifyErr error
		commitErr error
		want      error
		calls     int
	}{
		{want: nil, calls: 1},
		{verifyErr: errcode.AGENT003, want: errcode.AGENT003},
		{verifyErr: errcode.PLATFORM002, want: errcode.PLATFORM002},
		{commitErr: errcode.RES001, want: errcode.AGENT003, calls: 1},
		{commitErr: errcode.PLATFORM002, want: errcode.PLATFORM002, calls: 1},
	} {
		tx := &receiptTx{err: tc.commitErr}
		processor := ReceiptProcessor{Inbox: receiptFixture{tx: tx}, Verifier: verifierFixture{err: tc.verifyErr}}
		_, err := processor.Process(t.Context(), ports.TenantScope{})
		if !errors.Is(err, tc.want) || tx.calls != tc.calls {
			t.Fatalf("receipt error=%v commits=%d want error=%v commits=%d", err, tx.calls, tc.want, tc.calls)
		}
	}
	if _, err := (ReceiptProcessor{}).Process(t.Context(), ports.TenantScope{}); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("missing verifier accepted: %v", err)
	}
	processor := ReceiptProcessor{Inbox: receiptFixture{}, Verifier: verifierFixture{}}
	if _, err := processor.Process(t.Context(), ports.TenantScope{}); !errors.Is(err, errcode.PLATFORM001) {
		t.Fatalf("missing receipt row port accepted: %v", err)
	}
}
