package queue

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

// R-3 (wave3 residuals): an unclassified dispatch failure is still recorded as
// E-PLATFORM-001, and the worker logs one warning with the operation, step,
// River attempt and a closed dispatch_failure label, never the raw error.
func TestUnclassifiedDispatchFailureLogsOnlyItsLabel(t *testing.T) {
	var out bytes.Buffer
	args := stepDelivery{OrgID: ports.ID{1}, OutboxID: ports.ID{2}, OperationID: ports.ID{3}, Step: 4, Generation: 5}
	job := &river.Job[stepDelivery]{Args: args, JobRow: &rivertype.JobRow{Attempt: 2}}
	for _, tc := range []struct {
		classify func(error) string
		input    error
		want     string
	}{
		{func(error) string { return "store" }, errors.New("dial postgres://worker:password@db"), "store"},
		{nil, errors.New("dial postgres://worker:password@db"), "other"},
		{nil, context.DeadlineExceeded, "deadline"},
		{func(error) string { return "invented label" }, errors.New("password"), "other"},
	} {
		out.Reset()
		w := stepWorker{handle: func(context.Context, ports.DispatchNotice) error { return tc.input },
			classify: tc.classify, logger: slog.New(slog.NewTextHandler(&out, nil))}
		if err := w.Work(t.Context(), job); !errors.Is(err, errcode.PLATFORM001) {
			t.Fatalf("unclassified failure recorded as %v", err)
		}
		line := out.String()
		if !strings.Contains(line, "dispatch_failure="+tc.want) || !strings.Contains(line, "attempt=2") ||
			!strings.Contains(line, "step=4") || strings.Contains(line, "password") {
			t.Errorf("dispatch failure logged %q, want label %s and no raw error", line, tc.want)
		}
	}
}
