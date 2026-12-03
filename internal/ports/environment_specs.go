package ports

import (
	"context"
	"encoding/json"

	"github.com/codename-dev/codename/internal/model"
)

type DeclarationRecord struct {
	Kind, Name string
	ID         ID
	Generation int64
	Spec       json.RawMessage
	Registry   ID
}

type EnvironmentSpecs interface {
	EnvironmentDeclarations(context.Context, TenantScope, model.Action, []string) ([]DeclarationRecord, error)
	// ImageRegistry finds the organization's registry account for exactly this origin and repository.
	// It answers only a caller who may plan the action, so the answer tells nobody else what is registered.
	ImageRegistry(ctx context.Context, tx TenantTx, action model.Action, origin, repository string) (ID, bool, error)
}
