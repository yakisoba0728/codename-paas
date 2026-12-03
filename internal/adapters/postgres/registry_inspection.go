package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type RegistryPullMaterial struct {
	Origin, Repository string
	Version            ports.SecretVersionRef
	Payload            ports.StorageCiphertext
}

// WithRegistryPullMaterial keeps the ciphertext inside a worker-only callback.
// The API holds the application, registry and secret reference locks during inspection.
func (s *Store) WithRegistryPullMaterial(ctx context.Context, installation work.ID, in ports.RegistryInspection,
	use func(RegistryPullMaterial) error,
) error {
	if s.role != Worker || (s.installation != (work.ID{}) && s.installation != installation) ||
		in.Scope.InstallationID != installation || !in.Valid() || use == nil {
		return errcode.AUTH002
	}
	return s.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		org, local := postgresID(in.Scope.OrganizationID), postgresID(installation)
		if err := q.BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{OrgID: org, InstallationID: local}); err != nil {
			return databaseError("could not bind registry inspection scope", err)
		}
		if err := q.ShareTrustLock(ctx, local); err != nil {
			return databaseError("could not read registry inspection trust", err)
		}
		row, err := q.ReadRegistryInspection(ctx, sqlgen.ReadRegistryInspectionParams{
			InstallationID: local, TrustGeneration: signedStepGeneration(uint64(in.TrustGeneration)), OrgID: org, ProjectID: postgresID(in.Scope.ProjectID),
			EnvironmentID: postgresID(in.Scope.EnvironmentID), ApplicationID: postgresID(in.Application),
			RegistryID: postgresID(in.Registry), PullVersionID: postgresID(in.PullVersion),
			ApplicationGeneration: signedStepGeneration(uint64(in.ApplicationGeneration)), RegistryGeneration: signedStepGeneration(uint64(in.RegistryGeneration)),
		})
		if err != nil {
			return supplyLookup(err)
		}
		defer clear(row.Ciphertext)
		return use(RegistryPullMaterial{
			Origin: row.Origin, Repository: row.Repository,
			Version: ports.SecretVersionRef{SecretID: row.SecretID.Bytes, VersionID: in.PullVersion, Purpose: "registry-pull"},
			Payload: ports.StorageCiphertext{KeyID: row.KeyID, Data: row.Ciphertext},
		})
	})
}
