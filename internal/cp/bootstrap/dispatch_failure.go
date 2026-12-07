package bootstrap

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// cancelledDenial reads the operation again when the signer refused a step:
// a refusal after the operation's cancellation committed is that
// cancellation's result, so the dispatch ends as E-WORK-003 and the queue
// cancels the job instead of retrying it. Any other refusal stays as it was.
func cancelledDenial(check func(context.Context, ports.StepKey) error, next ports.DispatchHandler) ports.DispatchHandler {
	return func(ctx context.Context, notice ports.DispatchNotice) error {
		err := next(ctx, notice)
		if !errors.Is(err, cpipc.ErrDenied) {
			return err
		}
		key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID,
			Step: notice.Step, TrustGeneration: notice.TrustGeneration}
		if errors.Is(check(ctx, key), errcode.WORK003) {
			return errcode.WORK003
		}
		return err
	}
}

// dispatchFailure names an unclassified dispatch failure with a closed label.
func dispatchFailure(err error) string {
	var syntax *json.SyntaxError
	var unmarshal *json.UnmarshalTypeError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, cpipc.ErrUnavailable):
		return "signer-unavailable"
	case errors.Is(err, cpipc.ErrDenied):
		return "signer-denied"
	case errors.As(err, &syntax), errors.As(err, &unmarshal):
		return "codec"
	case errors.Is(err, postgres.ErrFenceLost), errors.Is(err, postgres.ErrLeaseBusy), errors.Is(err, postgres.ErrNotFound),
		errors.Is(err, postgres.ErrTenantScope), postgres.TemporaryConnectionError(err):
		return "store"
	default:
		return "other"
	}
}
