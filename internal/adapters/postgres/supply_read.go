package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

var _ ports.SupplyReader = (*PlanStore)(nil)

func (s *PlanStore) readSupply(ctx context.Context, q ports.SupplyQuery, read func(context.Context, *tenantTx) error) error {
	return s.InTenantTx(ctx, q.Scope, ports.ReadWrite, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx)
		resource := ports.ScopedResource{Scope: q.Scope.Ref(), Resource: work.ResourceRef{ID: q.Application}}
		rows := &planRows{tenantTx: tx, store: s}
		access, _, err := rows.access(ctx, q.Scope.Subject(), resource)
		if err != nil {
			return err
		}
		if _, err := policy.Evaluate(access, q.Scope.Subject(), q.Action, resource,
			ports.PolicySnapshot{Risk: model.RiskRead, Generation: access.Generation}, false); err != nil {
			return err
		}
		if err := read(ctx, tx); err != nil {
			return databaseError("could not read scoped supply metadata", err)
		}
		return s.identity.AppendInTx(ctx, tx, ports.AuditRecord{
			SubjectID: tx.session.PrincipalID(), RequestID: tx.session.TraceID(), Action: q.Action,
		})
	})
}

func (s *PlanStore) BuildPools(ctx context.Context, q ports.SupplyQuery) (out []ports.BuildPoolRecord, err error) {
	err = s.readSupply(ctx, q, func(ctx context.Context, tx *tenantTx) error {
		rows, err := tx.queries.ReadSupplyBuildPools(ctx, sqlgen.ReadSupplyBuildPoolsParams{
			OrgID: tx.org(), ResourceID: postgresID(q.ID), AfterID: postgresID(q.After), PageLimit: q.Limit,
		})
		for _, row := range rows {
			servers := make([]work.ID, 0, len(row.Servers))
			for _, server := range row.Servers {
				servers = append(servers, server.Bytes)
			}
			out = append(out, ports.BuildPoolRecord{
				SupplyMetadata: supplyMetadata(row.ID, row.PName, row.PGeneration, row.CreatedAt, row.UpdatedAt),
				Architecture:   row.Architecture, MaxConcurrent: int(row.MaxConcurrent), Servers: servers,
			})
		}
		return err
	})
	return
}

func (s *PlanStore) Artifacts(ctx context.Context, q ports.SupplyQuery) (out []ports.ArtifactRecord, err error) {
	err = s.readSupply(ctx, q, func(ctx context.Context, tx *tenantTx) error {
		ref := q.Scope.Ref()
		if q.Application != (work.ID{}) {
			parents, err := tx.queries.FindSupplyAppScope(ctx, sqlgen.FindSupplyAppScopeParams{OrgID: tx.org(), ID: postgresID(q.Application)})
			if err != nil {
				return supplyLookup(err)
			}
			if tx.scopeFor(parents.ProjectID, parents.EnvironmentID) != ref {
				return errcode.RES001
			}
		}
		rows, err := tx.queries.ReadSupplyArtifacts(ctx, sqlgen.ReadSupplyArtifactsParams{
			OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
			ApplicationID: postgresID(q.Application), ResourceID: postgresID(q.ID), AfterID: postgresID(q.After), PageLimit: q.Limit,
		})
		for _, row := range rows {
			value := ports.ArtifactRecord{
				SupplyMetadata: supplyMetadata(row.ID, row.AppName, 1, row.CreatedAt, row.CreatedAt),
				Digest:         digestValue(row.ADigest), Platforms: row.Platforms,
			}
			if row.SourceSha.Valid {
				value.SourceSHA = &row.SourceSha.String
			}
			out = append(out, value)
		}
		return err
	})
	return
}

func (s *PlanStore) Registries(ctx context.Context, q ports.SupplyQuery) ([]ports.RegistryRecord, error) {
	return readSupplyAs(ctx, s, q, func(ctx context.Context, tx *tenantTx) ([]sqlgen.ReadSupplyRegistriesRow, error) {
		return tx.queries.ReadSupplyRegistries(ctx, sqlgen.ReadSupplyRegistriesParams{
			OrgID: tx.org(), ResourceID: postgresID(q.ID), AfterID: postgresID(q.After), PageLimit: q.Limit,
		})
	}, registryRecord)
}

func (s *PlanStore) Sources(ctx context.Context, q ports.SupplyQuery) ([]ports.SourceRecord, error) {
	return readSupplyAs(ctx, s, q, func(ctx context.Context, tx *tenantTx) ([]sqlgen.ReadSupplySourcesRow, error) {
		return tx.queries.ReadSupplySources(ctx, sqlgen.ReadSupplySourcesParams{
			OrgID: tx.org(), ResourceID: postgresID(q.ID), AfterID: postgresID(q.After), PageLimit: q.Limit,
		})
	}, sourceRecord)
}

func readSupplyAs[R, T any](ctx context.Context, store *PlanStore, q ports.SupplyQuery,
	read func(context.Context, *tenantTx) ([]R, error), project func(R) T,
) (out []T, err error) {
	err = store.readSupply(ctx, q, func(ctx context.Context, tx *tenantTx) error {
		rows, err := read(ctx, tx)
		if err != nil {
			return err
		}
		out = make([]T, 0, len(rows))
		for _, row := range rows {
			out = append(out, project(row))
		}
		return nil
	})
	return out, err
}

func registryRecord(row sqlgen.ReadSupplyRegistriesRow) ports.RegistryRecord {
	return ports.RegistryRecord{
		SupplyMetadata: ports.SupplyMetadata{ID: row.ID.Bytes, Name: row.RName, Generation: work.Generation(unsignedCounter(row.RGeneration))},
		Origin:         row.Origin, Repository: row.Repository,
	}
}

func sourceRecord(row sqlgen.ReadSupplySourcesRow) ports.SourceRecord {
	return ports.SourceRecord{
		SupplyMetadata: ports.SupplyMetadata{ID: row.ID.Bytes, Name: row.SName, Generation: work.Generation(unsignedCounter(row.SGeneration))},
		Branch:         row.ApprovedBranch, RepositoryID: row.RepositoryID,
	}
}

func (s *PlanStore) Secrets(ctx context.Context, q ports.SupplyQuery) (out []ports.SecretRecord, err error) {
	err = s.readSupply(ctx, q, func(ctx context.Context, tx *tenantTx) error {
		ref := q.Scope.Ref()
		rows, err := tx.queries.ReadSupplySecrets(ctx, sqlgen.ReadSupplySecretsParams{
			OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
			ResourceID: postgresID(q.ID), AfterID: postgresID(q.After), PageLimit: q.Limit,
		})
		for _, row := range rows {
			applications := make([]work.ID, 0, len(row.Applications))
			for _, app := range row.Applications {
				applications = append(applications, app.Bytes)
			}
			out = append(out, ports.SecretRecord{
				SupplyMetadata: supplyMetadata(row.ID, row.SecretKey, row.PageGeneration, row.CreatedAt, row.UpdatedAt),
				Project:        row.ProjectID.Bytes, Environment: row.EnvironmentID.Bytes,
				Version: int(row.CurrentVersion), NeedsReview: row.NeedsReview, Applications: applications,
			})
		}
		return err
	})
	return
}

func (s *PlanStore) SecretScope(ctx context.Context, org ports.TenantScope, id work.ID) (ports.TenantScope, error) {
	ref := org.Ref()
	err := s.InTenantTx(ctx, org, ports.ReadOnly, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx)
		row, err := tx.queries.FindSupplySecretScope(ctx, sqlgen.FindSupplySecretScopeParams{OrgID: tx.org(), ID: postgresID(id)})
		ref.ProjectID, ref.EnvironmentID = row.ProjectID.Bytes, row.EnvironmentID.Bytes
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.RES001
		}
		return lookupError(err)
	})
	if err != nil {
		return ports.TenantScope{}, err
	}
	return model.NewTenantScope(org.Subject(), scopeKind(ref), ref)
}

func (s *PlanStore) EnvironmentProject(ctx context.Context, org, environment work.ID, actor ports.Principal) (work.ID, error) {
	return s.identity.ResolveEnvironment(ctx, org, environment, actor)
}

func supplyMetadata(id pgtype.UUID, name string, generation int64, created, updated pgtype.Timestamptz) ports.SupplyMetadata {
	// Legacy pools and empty secret references have no recorded creation time.
	epoch := time.Unix(0, 0).UTC()
	out := ports.SupplyMetadata{ID: id.Bytes, Name: name, Generation: work.Generation(unsignedCounter(generation)), CreatedAt: epoch, UpdatedAt: epoch}
	if created.Valid {
		out.CreatedAt = created.Time
	}
	if updated.Valid {
		out.UpdatedAt = updated.Time
	}
	return out
}

func (s *PlanStore) NamedSupplyID(ctx context.Context, scope ports.TenantScope, action model.Action, name string) (work.ID, error) {
	var id work.ID
	err := s.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx)
		row, err := tx.queries.FindSupplyName(ctx, sqlgen.FindSupplyNameParams{
			OrgID: tx.org(), Name: name, Action: string(action),
		})
		id = row.Bytes
		return lookupError(err)
	})
	return id, err
}
