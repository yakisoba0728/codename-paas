package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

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
			ID: row.ID.Bytes, Generation: row.Generation, Spec: row.Spec, Registry: row.RegistryID.Bytes, Source: row.SourceID.Bytes})
	}
	return result, nil
}

func (s *PlanStore) ImageRegistry(ctx context.Context, transaction ports.TenantTx, action model.Action,
	origin, repository string) (ports.ID, bool, error) {
	tx, err := s.authorizedSpecPlan(ctx, transaction, action)
	if err != nil {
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

func (s *PlanStore) GitBinding(ctx context.Context, transaction ports.TenantTx, action model.Action,
	source, registry ports.ID) (ports.SpecGitBinding, error) {
	tx, err := s.authorizedSpecPlan(ctx, transaction, action)
	if err != nil {
		return ports.SpecGitBinding{}, err
	}
	return tx.readSpecGitBinding(ctx, source, registry)
}

func (s *PlanStore) authorizedSpecPlan(ctx context.Context, transaction ports.TenantTx, action model.Action) (*tenantTx, error) {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store != s.identity.store || tx.session.scope.Kind() != work.ScopeEnvironment || !plans.LocalConfiguration(action) {
		return nil, ErrTenantScope
	}
	scope := tx.session.scope
	resource := ports.ScopedResource{Scope: scope.Ref(), Resource: work.ResourceRef{ID: scope.Ref().EnvironmentID}}
	boundary, err := (&planRows{tenantTx: tx, store: s}).Boundary(ctx, scope.Subject(), action, resource, nil)
	if err != nil {
		return nil, err
	}
	if _, err := policy.Evaluate(boundary.Access, scope.Subject(), action, resource, boundary.Policy, false); err != nil {
		return nil, err
	}
	return tx, nil
}

func (tx *tenantTx) readSpecGitBinding(ctx context.Context, source, registry work.ID) (ports.SpecGitBinding, error) {
	connection, err := tx.queries.LockSpecGitSource(ctx, sqlgen.LockSpecGitSourceParams{OrgID: tx.org(), ID: postgresID(source)})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ports.SpecGitBinding{}, databaseError("could not read the Git source connection", err)
	}
	account, err := tx.queries.LockSupplyRegistryOrigin(ctx, sqlgen.LockSupplyRegistryOriginParams{OrgID: tx.org(), ID: postgresID(registry)})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ports.SpecGitBinding{}, databaseError("could not read the Git build registry", err)
	}
	return ports.SpecGitBinding{
		SourceID: connection.ID.Bytes, SourceName: connection.Name,
		InstallationID: connection.GithubInstallationID, RepositoryID: connection.RepositoryID,
		Branch:     connection.ApprovedBranch,
		RegistryID: account.ID.Bytes, RegistryOrigin: account.Origin, RegistryRepository: account.Repository,
		PushVersion: account.PushVersionID.Bytes,
	}, nil
}
