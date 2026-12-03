package ports

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

type OrganizationAIChange struct {
	Scope          model.TenantScope
	Intent         ActionIntent
	BaseGeneration work.Generation
	IdempotencyKey string
	Disabled       bool
}

// RequestBudget is one D-046 ceiling on an AI credential, counted where the request enters.
type RequestBudget struct {
	Purpose string
	Limit   int32
	Window  time.Duration
}

type OrganizationAIWriter interface {
	SetOrganizationAI(context.Context, OrganizationAIChange, func(context.Context, TenantTx) error) (work.Generation, error)
}
