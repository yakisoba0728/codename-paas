package gateway

import (
	"context"
	"errors"
	"log/slog"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// inboxEnd ends the session of a frame the receipt inbox did not take. Only
// the inbox's refusal (an installation the gateway does not serve) is a
// refusal; any other failure ends the session as unavailable, so the node
// sends the frame again. The warning carries a fixed cause, not the error.
func inboxEnd(ctx context.Context, scope Scope, frame string, err error) error {
	refused := errors.Is(err, cpipc.ErrDenied) || agentwire.IsDenied(err)
	slog.WarnContext(ctx, "agent frame not queued in the receipt inbox", "agent_id", scope.Agent,
		"frame", frame, "inbox_failure", inboxFailure(err, refused))
	if refused {
		return ended(reasonInboxDenied, agentwire.Denied())
	}
	return ended(reasonInboxUnavailable, agentwire.Unavailable())
}

func inboxFailure(err error, refused bool) string {
	switch {
	case refused:
		return "denied"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	default:
		return "store"
	}
}
