package gateway

import (
	"context"
	"errors"
	"log/slog"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// ErrInboxFrameTooLarge is the inbox's refusal of a frame larger than it
// holds. Sending the same frame again cannot succeed, so the session ends as
// a refusal with its own reason (it is the node's fault, not quarantine).
var ErrInboxFrameTooLarge = errors.New("frame exceeds the receipt inbox limit")

// ErrInboxConfig is an inbox whose store is not configured for the gateway
// (another database role, or no organization). It is the CP's fault, so the
// session ends as unavailable rather than refusing the node.
var ErrInboxConfig = errors.New("receipt inbox store is misconfigured")

// inboxEnd ends the session of a frame the receipt inbox did not take. The
// inbox's refusals (an installation the gateway does not serve, a frame too
// large to hold) are refusals; any other failure ends the session as
// unavailable, so the node sends the frame again. The warning carries a fixed
// cause, not the error.
func inboxEnd(ctx context.Context, scope Scope, frame string, err error) error {
	tooLarge := errors.Is(err, ErrInboxFrameTooLarge)
	refused := !tooLarge && (errors.Is(err, cpipc.ErrDenied) || agentwire.IsDenied(err))
	slog.WarnContext(ctx, "agent frame not queued in the receipt inbox", "agent_id", scope.Agent,
		"frame", frame, "inbox_failure", inboxFailure(err, refused, tooLarge))
	switch {
	case tooLarge:
		return ended(reasonInboxFrameTooLarge, agentwire.Denied())
	case refused:
		return ended(reasonInboxDenied, agentwire.Denied())
	default:
		return ended(reasonInboxUnavailable, agentwire.Unavailable())
	}
}

func inboxFailure(err error, refused, tooLarge bool) string {
	switch {
	case tooLarge:
		return "frame-too-large"
	case refused:
		return "denied"
	case errors.Is(err, ErrInboxConfig):
		return "config"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	default:
		return "store"
	}
}
