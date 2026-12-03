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

type BackupStore struct{ Plans *PlanStore }

var _ ports.BackupReader = BackupStore{}

func (s BackupStore) BackupScope(ctx context.Context, actor ports.Principal) (ports.TenantScope, error) {
	identity := s.Plans.identity
	org, err := identity.OwnerOrganization(ctx)
	if err != nil {
		return ports.TenantScope{}, err
	}
	scope, err := model.NewTenantScope(actor, work.ScopeOrganization, model.ScopeRef{
		InstallationID: identity.installation, OrganizationID: org,
	})
	if err != nil {
		return ports.TenantScope{}, errcode.RES001
	}
	return scope, nil
}

func (s BackupStore) Backups(ctx context.Context, query ports.BackupResourceQuery) ([]ports.BackupRecord, error) {
	return readBackupResource(ctx, s, query, "getBackup", "listBackup", work.ScopeOrganization,
		func(q *sqlgen.Queries) ([]sqlgen.ReadBackupsRow, error) {
			ref := query.Scope.Ref()
			return q.ReadBackups(ctx, sqlgen.ReadBackupsParams{
				OrgID: postgresID(ref.OrganizationID), InstallationID: postgresID(ref.InstallationID), ID: postgresID(query.ID),
				AsOf: timestamp(query.AsOf), BeforeID: postgresID(query.Before), BeforeTime: timestamp(query.BeforeTime), PageLimit: query.Limit,
			})
		}, func(row sqlgen.ReadBackupsRow) ports.BackupRecord {
			created := row.CreatedAt.Time
			var digest *work.Digest
			if len(row.ArtifactDigest) == len(work.Digest{}) {
				digest = new(work.Digest(row.ArtifactDigest))
			}
			return ports.BackupRecord{
				BackupResourceMeta: ports.BackupResourceMeta{
					ID: row.ID.Bytes, Name: work.ID(row.ID.Bytes).String(), Generation: 1, Created: created,
					Updated: latestBackupTimestamp(created, row.CompletedAt, row.VerifiedAt),
				},
				Policy: row.PolicyID.Bytes, Phase: row.Phase, ArtifactDigest: digest,
				Completed: backupTimestamp(row.CompletedAt), Verified: backupTimestamp(row.VerifiedAt),
			}
		})
}

func (s BackupStore) BackupDestinations(ctx context.Context, query ports.BackupResourceQuery) ([]ports.BackupDestinationRecord, error) {
	return readBackupResource(ctx, s, query, "getBackupDestination", "listBackupDestination", work.ScopeOrganization,
		func(q *sqlgen.Queries) ([]sqlgen.ReadBackupDestinationsRow, error) {
			ref := query.Scope.Ref()
			return q.ReadBackupDestinations(ctx, sqlgen.ReadBackupDestinationsParams{
				OrgID: postgresID(ref.OrganizationID), InstallationID: postgresID(ref.InstallationID), ID: postgresID(query.ID),
				BeforeID: postgresID(query.Before), PageLimit: query.Limit,
			})
		}, func(row sqlgen.ReadBackupDestinationsRow) ports.BackupDestinationRecord {
			return ports.BackupDestinationRecord{
				BackupResourceMeta: ports.BackupResourceMeta{ID: row.ID.Bytes, Name: row.Name, Generation: row.Generation, Created: query.AsOf},
				Bucket:             row.Bucket, Prefix: row.Prefix, Checked: backupTimestamp(row.CheckedAt),
			}
		})
}

func (s BackupStore) BackupPolicies(ctx context.Context, query ports.BackupResourceQuery) ([]ports.BackupPolicyRecord, error) {
	return readBackupResource(ctx, s, query, "getBackupPolicy", "listBackupPolicy", work.ScopeOrganization,
		func(q *sqlgen.Queries) ([]sqlgen.ReadBackupPoliciesRow, error) {
			ref := query.Scope.Ref()
			return q.ReadBackupPolicies(ctx, sqlgen.ReadBackupPoliciesParams{
				OrgID: postgresID(ref.OrganizationID), InstallationID: postgresID(ref.InstallationID), ID: postgresID(query.ID),
				AsOf: timestamp(query.AsOf), BeforeID: postgresID(query.Before), BeforeTime: timestamp(query.BeforeTime), PageLimit: query.Limit,
			})
		}, func(row sqlgen.ReadBackupPoliciesRow) ports.BackupPolicyRecord {
			return ports.BackupPolicyRecord{
				BackupResourceMeta: ports.BackupResourceMeta{ID: row.ID.Bytes, Name: row.Name,
					Generation: row.Generation, Created: row.CreatedAt.Time, Updated: row.UpdatedAt.Time},
				Destination: row.DestinationID.Bytes, Schedule: row.Schedule, RetentionDays: int(row.RetentionDays), Evaluation: row.Evaluation,
			}
		})
}

func (s BackupStore) VolumeClaims(ctx context.Context, query ports.BackupResourceQuery) ([]ports.VolumeClaimRecord, error) {
	return readBackupResource(ctx, s, query, "getVolumeClaim", "listVolumeClaim", work.ScopeEnvironment,
		func(q *sqlgen.Queries) ([]sqlgen.ReadVolumeClaimsRow, error) {
			ref := query.Scope.Ref()
			return q.ReadVolumeClaims(ctx, sqlgen.ReadVolumeClaimsParams{
				OrgID: postgresID(ref.OrganizationID), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
				ID: postgresID(query.ID), AsOf: timestamp(query.AsOf), BeforeID: postgresID(query.Before),
				BeforeTime: timestamp(query.BeforeTime), PageLimit: query.Limit,
			})
		}, func(row sqlgen.ReadVolumeClaimsRow) ports.VolumeClaimRecord {
			return ports.VolumeClaimRecord{
				BackupResourceMeta: ports.BackupResourceMeta{ID: row.ID.Bytes, Name: row.Name,
					Generation: row.Generation, Created: row.CreatedAt.Time, Updated: row.UpdatedAt.Time},
				Server: row.ServerID.Bytes, AccessMode: row.AccessMode, SizeBytes: row.SizeBytes,
			}
		})
}

func readBackupResource[Row, Record any](ctx context.Context, store BackupStore, query ports.BackupResourceQuery,
	get, list model.Action, kind work.ScopeKind, read func(*sqlgen.Queries) ([]Row, error), record func(Row) Record) ([]Record, error) {
	scope := query.Scope
	if scope.Kind() != kind || query.Limit < 1 || query.Limit > 101 || query.AsOf.IsZero() {
		return nil, ErrTenantScope
	}
	action := list
	if query.ID != (work.ID{}) {
		action = get
	}
	var result []Record
	err := store.Plans.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		db := tx.(*tenantTx)
		if kind == work.ScopeOrganization {
			if err := requireBackupOwner(ctx, db); err != nil {
				return err
			}
		}
		rows, err := store.Plans.InTenant(tx)
		if err != nil {
			return err
		}
		resource := ports.ScopedResource{Scope: scope.Ref(), Resource: work.ResourceRef{ID: query.ID}}
		access, _, err := rows.(*planRows).access(ctx, scope.Subject(), resource)
		if errors.Is(err, ErrNotFound) {
			return errcode.RES001
		}
		if err != nil {
			return err
		}
		if _, err = policy.Evaluate(access, scope.Subject(), action, resource,
			ports.PolicySnapshot{Generation: access.Generation, Risk: model.RiskRead}, false); err != nil {
			return errcode.RES001
		}
		data, err := read(db.queries)
		if err != nil {
			return databaseError("could not read backup resources", err)
		}
		result = make([]Record, 0, len(data))
		for _, row := range data {
			result = append(result, record(row))
		}
		return nil
	})
	return result, err
}

func requireBackupOwner(ctx context.Context, db *tenantTx) error {
	ref := db.session.scope.Ref()
	if db.session.scope.Kind() != work.ScopeOrganization {
		return errcode.RES001
	}
	owner, err := db.queries.OwnerOrganization(ctx, postgresID(ref.InstallationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.RES001
	}
	if err != nil {
		return lookupError(err)
	}
	if owner.Bytes != ref.OrganizationID {
		return errcode.RES001
	}
	return nil
}

func backupTimestamp(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}
	return new(value.Time.UTC())
}

func latestBackupTimestamp(created time.Time, values ...pgtype.Timestamptz) time.Time {
	for _, value := range values {
		if value.Valid && value.Time.After(created) {
			created = value.Time
		}
	}
	return created.UTC()
}
