package bootstrap

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestEdgeResultUnknownReceipt(t *testing.T) {
	for _, tt := range []struct {
		name, code string
		observed   uint64
		wantErr    error
	}{
		{name: "executor", code: "result-unknown"},
		{name: "journal recovery", code: string(errcode.WORK002)},
		{name: "unexpected code", code: string(errcode.ROUTE002), wantErr: errcode.AGENT003},
		{name: "unexpected observation", code: "result-unknown", observed: 1, wantErr: errcode.AGENT003},
	} {
		t.Run(tt.name, func(t *testing.T) {
			receipt := &agentwire.Receipt{ReceiptPhase: agentwire.ResultUnknown, ResourceGeneration: 1,
				ResourceFence: 1, LeaseFence: 1, Attempt: 1, Code: tt.code, ObservedGeneration: tt.observed}
			phase, outcome, err := edgeReceiptPhase(receipt)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("receipt verification: got %v, want %v", err, tt.wantErr)
			}
			if err == nil && (phase != "ResultUnknown" || outcome != runtime.OutcomeUnknown) {
				t.Fatalf("receipt projected as %q, %v", phase, outcome)
			}
		})
	}
}
