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
}

type EnvironmentSpecs interface {
	EnvironmentDeclarations(context.Context, TenantScope, model.Action, []string) ([]DeclarationRecord, error)
}
