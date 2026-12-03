package postgres

import (
	"context"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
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
			ID: row.ID.Bytes, Generation: row.Generation, Spec: row.Spec, Registry: row.RegistryID.Bytes})
	}
	return result, nil
}

func (s *PlanStore) ImageRegistry(ctx context.Context, transaction ports.TenantTx, action model.Action,
	origin, repository string) (ports.ID, bool, error) {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store != s.identity.store || tx.session.scope.Kind() != work.ScopeEnvironment || !plans.LocalConfiguration(action) {
		return ports.ID{}, false, ErrTenantScope
	}
	scope := tx.session.scope
	resource := ports.ScopedResource{Scope: scope.Ref(), Resource: work.ResourceRef{ID: scope.Ref().EnvironmentID}}
	boundary, err := (&planRows{tenantTx: tx, store: s}).Boundary(ctx, scope.Subject(), action, resource, nil)
	if err != nil {
		return ports.ID{}, false, err
	}
	if _, err := policy.Evaluate(boundary.Access, scope.Subject(), action, resource, boundary.Policy, false); err != nil {
		return ports.ID{}, false, err
	}
	accounts, err := tx.queries.FindSpecRegistry(ctx, sqlgen.FindSpecRegistryParams{OrgID: tx.org(), Origin: origin, Repository: repository})
	if err != nil {
		return ports.ID{}, false, databaseError("could not look up the image registry", err)
	}
	if len(accounts) != 1 {
		return ports.ID{}, false, nil
	}
	return accounts[0].Bytes, true, nil
}
