package ports

import (
	"context"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

type HeldRetryAgentRequest struct {
	Scope             model.ScopeRef
	Target, Agent     work.ID
	Trust, Enrollment work.Generation
	Action            work.ActionKind
}

type HeldRetryAgentChecker func(context.Context, HeldRetryAgentRequest) (bool, error)
