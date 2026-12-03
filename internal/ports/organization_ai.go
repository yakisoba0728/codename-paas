package ports

import (
	"context"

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

type OrganizationAIWriter interface {
	SetOrganizationAI(context.Context, OrganizationAIChange, func(context.Context, TenantTx) error) (work.Generation, error)
}
