package postgres

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type ArtifactRegistry struct {
	Origin, Repository string
	PullCredential     work.ID
	Generation         work.Generation
	TrustGeneration    work.Generation
	Scope              model.ScopeRef
}

func (s *PlanStore) ArtifactOrigin(ctx context.Context, transaction ports.TenantTx, app, registry work.ID, base int64) (ArtifactRegistry, error) {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store != s.identity.store {
		return ArtifactRegistry{}, ErrTenantScope
	}
	scope := tx.session.scope
	resource := ports.ScopedResource{Scope: scope.Ref(), Resource: work.ResourceRef{ID: app}}
	rows := &planRows{tenantTx: tx, store: s}
	access, trust, err := rows.access(ctx, scope.Subject(), resource)
	if err != nil {
		return ArtifactRegistry{}, err
	}
	if _, err := policy.Evaluate(access, scope.Subject(), ports.PlanArtifactSubmit, resource,
		ports.PolicySnapshot{Risk: model.RiskChange, Generation: access.Generation}, false); err != nil {
		return ArtifactRegistry{}, err
	}
	application, source, err := tx.artifactRegistry(ctx, postgresID(app), postgresID(registry))
	if err != nil {
		return ArtifactRegistry{}, err
	}
	if application.Generation != base {
		return ArtifactRegistry{}, errcode.PLAN003
	}
	return ArtifactRegistry{Origin: source.Origin, Repository: source.Repository, Generation: work.Generation(unsignedCounter(source.Generation)),
		PullCredential: source.PullVersionID.Bytes, Scope: scope.Ref(), TrustGeneration: trust}, nil
}

// ArtifactCollectionReserved refuses a digest the registry collector has
// claimed and not yet released. The registry may already have dropped the
// manifest, so this runs before the registry is inspected.
func (s *PlanStore) ArtifactCollectionReserved(ctx context.Context, transaction ports.TenantTx, app, registry work.ID, digest work.Digest) error {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store != s.identity.store {
		return ErrTenantScope
	}
	return tx.collectionReserved(ctx, postgresID(app), postgresID(registry), digest[:])
}

// collectionReserved reports a live collection claim on the digest in the
// given registry, or in the application's registry when none is given. The
// insert triggers stay authoritative; this only answers before them.
func (tx *tenantTx) collectionReserved(ctx context.Context, app, registry pgtype.UUID, digest []byte) error {
	var reserved bool
	err := tx.raw.QueryRow(ctx, `SELECT EXISTS (
    SELECT FROM registry_collection_claims c
    JOIN applications app ON app.org_id = c.org_id
    WHERE c.org_id = $1 AND app.id = $2 AND c.registry_id = coalesce($3::uuid, app.registry_id)
      AND c.digest = $4::bytea AND c.deleted_at IS NULL)`, tx.org(), app, registry, digest).Scan(&reserved)
	if err != nil {
		return databaseError("could not read registry collection claims", err)
	}
	if reserved {
		return errcode.RegistryCollectionInProgress
	}
	return nil
}

func (tx *tenantTx) lockSupplyApp(ctx context.Context, id pgtype.UUID) (sqlgen.LockSupplyAppRow, error) {
	ref := tx.session.scope.Ref()
	row, err := tx.queries.LockSupplyApp(ctx, sqlgen.LockSupplyAppParams{
		OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), ID: id,
	})
	return row, supplyLookup(err)
}

func (tx *tenantTx) artifactRegistry(ctx context.Context, appID, registryID pgtype.UUID) (sqlgen.LockSupplyAppRow, sqlgen.LockSupplyRegistryOriginRow, error) {
	app, err := tx.lockSupplyApp(ctx, appID)
	if err != nil {
		return app, sqlgen.LockSupplyRegistryOriginRow{}, err
	}
	if app.RegistryID != registryID || !registryID.Valid {
		return app, sqlgen.LockSupplyRegistryOriginRow{}, errcode.RES001
	}
	row, err := tx.queries.LockSupplyRegistryOrigin(ctx, sqlgen.LockSupplyRegistryOriginParams{OrgID: tx.org(), ID: registryID})
	if err != nil {
		return app, row, supplyLookup(err)
	}
	if row.PullVersionID.Valid {
		version := work.ID(row.PullVersionID.Bytes)
		if _, err := tx.supplyCredential(ctx, &version, "registry-pull"); err != nil {
			return app, row, err
		}
	}
	return app, row, nil
}

func (tx *tenantTx) planArtifact(ctx context.Context, id pgtype.UUID, input ports.SupplyArtifactPlan, review *PlanEvaluation) (supplyEffect, error) {
	if input.Digest == (work.Digest{}) || len(input.Platforms) == 0 || len(input.Platforms) > 2 {
		return nil, errcode.REQ006
	}
	registry := postgresID(input.RegistryRef)
	app, source, err := tx.artifactRegistry(ctx, id, registry)
	if err != nil {
		return nil, err
	}
	if work.Generation(unsignedCounter(source.Generation)) != input.RegistryGeneration {
		return nil, errcode.PLAN003
	}
	setSupplyTarget(review, app.Name, app.Generation)
	return func(plan model.PlanID) error {
		ref := review.Resource.Scope
		sha := pgtype.Text{}
		if input.SourceSHA != nil {
			sha = pgtype.Text{String: *input.SourceSHA, Valid: true}
		}
		key := sqlgen.FindSupplyArtifactParams{OrgID: tx.org(), ApplicationID: id, RegistryID: registry, Digest: input.Digest[:]}
		existing, err := tx.queries.FindSupplyArtifact(ctx, key)
		if err == nil {
			if existing.SourceSha != sha || !slices.Equal(existing.Platforms, input.Platforms) {
				return errcode.PLAN003
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return supplyLookup(err)
		}
		return supplyWrite(tx.queries.WriteSupplyArtifact(ctx, sqlgen.WriteSupplyArtifactParams{
			OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
			ApplicationID: id, ID: postgresID(work.ID(plan)), RegistryID: registry, Digest: input.Digest[:],
			SourceSha: sha, Platforms: input.Platforms,
		}))
	}, nil
}
