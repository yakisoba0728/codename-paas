package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type BackupProbeGrant struct {
	Scope                    model.ScopeRef
	Version                  ports.SecretVersionRef
	Payload                  ports.StorageCiphertext
	Endpoint, Bucket, Prefix string
}

// ProbeBackupDestination fences the network test against concurrent changes to the
// approved destination and records the observation using the worker's limited ACL.
func (s *Store) ProbeBackupDestination(ctx context.Context, probe ports.BackupProbe,
	verify func(context.Context, BackupProbeGrant) error) (ports.BackupProbeResult, error) {
	if !probe.Valid() || verify == nil || s.role != Worker || s.installation == (work.ID{}) {
		return ports.BackupProbeResult{}, errcode.RES001
	}
	var result ports.BackupProbeResult
	err := s.inWorkerTx(ctx, probe.Organization, func(tx pgx.Tx, q *sqlgen.Queries) error {
		// Use the same transaction lock as API credential and destination updates.
		if err := q.LockPlanKey(ctx, "api-tenant/"+probe.Organization.String()); err != nil {
			return databaseError("could not fence backup destination probe", err)
		}
		if err := lockInstallationTrust(ctx, tx, s.installation); err != nil {
			return err
		}
		if err := checkBackupWritable(ctx, q, s.installation); err != nil {
			return err
		}
		binding := sqlgen.ReadBackupProbeParams{OrgID: postgresID(probe.Organization),
			InstallationID: postgresID(s.installation), ID: postgresID(probe.Destination), Generation: probe.Generation}
		row, err := q.ReadBackupProbe(ctx, binding)
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.RES001
		}
		if err != nil {
			return databaseError("could not load approved backup probe", err)
		}
		scope := model.ScopeRef{InstallationID: s.installation, OrganizationID: probe.Organization}
		err = verify(ctx, BackupProbeGrant{
			Scope: scope, Version: ports.SecretVersionRef{SecretID: row.SecretID.Bytes, VersionID: row.VersionID.Bytes, Purpose: "backup"},
			Payload:  ports.StorageCiphertext{KeyID: row.KeyID, Data: row.Ciphertext},
			Endpoint: row.Endpoint, Bucket: row.Bucket, Prefix: row.Prefix,
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		result = ports.BackupProbeResult{CheckedAt: time.Now().UTC(), Reachable: err == nil}
		outcome := "failed"
		if result.Reachable {
			at, err := q.RecordBackupDestinationProbe(ctx, sqlgen.RecordBackupDestinationProbeParams(binding))
			if err != nil {
				return databaseError("could not record backup probe", err)
			}
			result.CheckedAt, outcome = at.Time.UTC(), "completed"
		}
		return databaseError("could not audit backup probe", q.WriteTenantAudit(ctx, sqlgen.WriteTenantAuditParams{
			OrgID: binding.OrgID, SubjectActor: postgresID(work.ID(probe.Subject)), RequestID: postgresID(work.ID(probe.Request)),
			Action: "verifyBackupDestination", Result: outcome, SafeFields: []byte("{}"),
		}))
	})
	if err != nil {
		return ports.BackupProbeResult{}, err
	}
	return result, nil
}
