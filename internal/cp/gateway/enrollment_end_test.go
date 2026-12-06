package gateway

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type failingIntake struct{ err error }

func (i failingIntake) Enroll(context.Context, *agentwire.EnrollRequest) (*agentwire.EnrollResponse, error) {
	return nil, i.err
}

func (i failingIntake) Return(context.Context, *agentwire.ReturnRequest) (*agentwire.ReturnResponse, error) {
	return nil, i.err
}

// The enrollment port answers a signer refusal as permission_denied and a
// call that reached no decision (the signer or its store down, a deadline) as
// unavailable, instead of refusing both (final reverify follow-up).
func TestEnrollmentIntakeTellsUndecidedCallsFromRefusals(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{cpipc.ErrUnavailable, "unavailable"},
		{context.DeadlineExceeded, "unavailable"},
		{fmt.Errorf("%w: dial unix: connection refused", cpipc.ErrUnavailable), "unavailable"},
		{errors.New("unplaced failure"), "permission_denied"},
		{cpipc.ErrDenied, "permission_denied"},
	} {
		intake := decidedIntake{failingIntake{c.err}}
		_, enrolled := intake.Enroll(t.Context(), &agentwire.EnrollRequest{})
		_, returned := intake.Return(t.Context(), &agentwire.ReturnRequest{})
		if agentwire.StreamEndCode(enrolled) != c.want || agentwire.StreamEndCode(returned) != c.want {
			t.Errorf("intake failing with %v answered %s/%s, want %s", c.err,
				agentwire.StreamEndCode(enrolled), agentwire.StreamEndCode(returned), c.want)
		}
	}
	if _, err := (decidedIntake{failingIntake{}}).Enroll(t.Context(), &agentwire.EnrollRequest{}); err != nil {
		t.Fatalf("a successful call answered %v", err)
	}
}
