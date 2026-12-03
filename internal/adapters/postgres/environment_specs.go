package postgres

import (
	"context"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

var _ ports.EnvironmentSpecs = (*PlanStore)(nil)

func (s *PlanStore) EnvironmentDeclarations(ctx context.Context, scope ports.TenantScope, action model.Action,
	keys []string) ([]ports.DeclarationRecord, error) {
	if scope.Kind() != work.ScopeEnvironment || (action != "validateSpec" && action != "diffSpec" && action != "exportSpec") {
		return nil, errcode.RES001
	}
	var result []ports.DeclarationRecord
	err := s.readEdge(ctx, scope, action, ports.ID{}, func(ctx context.Context, tx *tenantTx) error {
		if action == "validateSpec" {
			return nil
		}
		var err error
		result, err = readEnvironmentDeclarations(ctx, tx, keys)
		return err
	})
	return result, err
}

func readEnvironmentDeclarations(ctx context.Context, tx *tenantTx, keys []string) ([]ports.DeclarationRecord, error) {
	ref := tx.session.scope.Ref()
	rows, err := tx.queries.ReadEnvironmentDeclarations(ctx, sqlgen.ReadEnvironmentDeclarationsParams{
		OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), ResourceKeys: keys,
	})
	if err != nil {
		return nil, databaseError("could not read environment declarations", err)
	}
	result := make([]ports.DeclarationRecord, 0, len(rows))
	for _, row := range rows {
		result = append(result, ports.DeclarationRecord{Kind: row.Kind, Name: row.Name,
			ID: row.ID.Bytes, Generation: row.Generation, Spec: row.Spec})
	}
	return result, nil
}
