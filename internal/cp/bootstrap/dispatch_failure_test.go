package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// R-3 (wave3 residuals): the signer refusing a step after the operation's
// cancellation committed is the cancellation's result, so the dispatch ends
// as E-WORK-003 (the queue cancels the job instead of retrying it). Without a
// committed cancellation the refusal stays as it was.
func TestSignerDenialAfterCancellationIsTheCancellation(t *testing.T) {
	notice := ports.DispatchNotice{OperationID: ports.OperationID{3}, Step: 4, TrustGeneration: 5}
	notice.OrganizationID = ports.ID{1}
	denied := func(context.Context, ports.DispatchNotice) error { return fmt.Errorf("sign: %w", cpipc.ErrDenied) }
	for _, tc := range []struct {
		name      string
		check     error
		cancelled bool
	}{
		{"cancellation committed", errcode.WORK003, true},
		{"still running", nil, false},
		{"state unreadable", errors.New("store down"), false},
	} {
		var checked ports.StepKey
		handle := cancelledDenial(func(_ context.Context, key ports.StepKey) error { checked = key; return tc.check }, denied)
		err := handle(t.Context(), notice)
		if errors.Is(err, errcode.WORK003) != tc.cancelled || errors.Is(err, cpipc.ErrDenied) == tc.cancelled {
			t.Errorf("%s: dispatch ended %v, want cancelled=%v", tc.name, err, tc.cancelled)
		}
		if checked.OperationID != notice.OperationID || checked.OrganizationID != notice.OrganizationID {
			t.Errorf("%s: the cancellation check read another operation: %+v", tc.name, checked)
		}
	}
	other := cancelledDenial(func(context.Context, ports.StepKey) error {
		t.Fatal("a failure other than the signer's refusal read the operation")
		return nil
	}, func(context.Context, ports.DispatchNotice) error { return cpipc.ErrUnavailable })
	if err := other(t.Context(), notice); !errors.Is(err, cpipc.ErrUnavailable) {
		t.Fatalf("unavailable signer ended %v", err)
	}
}

func TestDispatchFailureLabels(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "deadline"},
		{context.Canceled, "canceled"},
		{fmt.Errorf("sign: %w", cpipc.ErrUnavailable), "signer-unavailable"},
		{fmt.Errorf("sign: %w", cpipc.ErrDenied), "signer-denied"},
		{postgres.ErrFenceLost, "store"},
		{postgres.ErrTenantScope, "store"},
		{fmt.Errorf("decode: %w", &json.SyntaxError{}), "codec"},
		{errors.New("anything else"), "other"},
	} {
		if got := dispatchFailure(tc.err); got != tc.want {
			t.Errorf("dispatchFailure(%v) = %s, want %s", tc.err, got, tc.want)
		}
	}
}
