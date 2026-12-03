package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	BackupCreateAction model.Action = "planBackupCreate"
	BackupVerifyAction model.Action = "planBackupVerify"
)

func IsBackupJob(action model.Action) bool {
	return action == BackupCreateAction || action == BackupVerifyAction
}

type backupJobReview struct {
	Policy, Destination, Credential, Backup work.ID
	PolicyGeneration, DestinationGeneration int64
	RetentionDays                           int32
	Location, Artifact, Manifest            work.Digest
}

type BackupJobPlans struct{}

func (BackupJobPlans) Evaluate(ctx context.Context, tx ports.TenantTx, action model.Action,
	resource ports.ScopedResource, raw json.RawMessage) (PlanEvaluation, error) {
	db := tx.(*tenantTx)
	if db.session.scope.Ref() != resource.Scope || resource.Resource.ID == (work.ID{}) {
		return PlanEvaluation{}, errcode.RES001
	}
	if err := requireBackupOwner(ctx, db); err != nil {
		return PlanEvaluation{}, err
	}
	var input struct {
		BaseGeneration work.Generation `json:"baseGeneration"`
		Policy         work.ID         `json:"policyRef,omitempty"`
	}
	if jsonv2.Unmarshal(raw, &input, jsonv2.RejectUnknownMembers(true)) != nil || input.BaseGeneration == 0 ||
		(action == BackupCreateAction && input.Policy != resource.Resource.ID) ||
		(action == BackupVerifyAction && input.Policy != (work.ID{})) {
		return PlanEvaluation{}, errcode.REQ006
	}
	review, err := resolveBackupJob(ctx, db.queries, resource.Scope, action, resource.Resource.ID)
	if err != nil {
		return PlanEvaluation{}, err
	}
	generation := work.Generation(1) // The artifact is immutable. Verification adds observations.
	if action == BackupCreateAction {
		generation = work.Generation(unsignedCounter(review.PolicyGeneration))
	}
	credential, err := db.SecretVersion(ctx, review.Credential)
	if err != nil || credential.Purpose != "backup" {
		return PlanEvaluation{}, errcode.BACKUP001
	}
	if err := checkBackupCheckpoint(ctx, db.queries, resource.Scope.InstallationID); err != nil {
		return PlanEvaluation{}, err
	}
	payload, err := json.Marshal([]backupJobReview{review})
	if err != nil {
		return PlanEvaluation{}, err
	}
	db.backupJobInput, db.backupJobBase = payload, input.BaseGeneration
	resource.Resource.Generation = generation
	rule, _ := policy.Lookup(action)
	return PlanEvaluation{Resource: resource, Risk: rule.Risk, DiffDigest: sha256.Sum256(payload),
		Changes: []plans.ChangeUnit{{Target: resource.Resource.ID, Transition: action}}}, nil
}

// The plan service enqueues the approved job in the same transaction as apply.
func (BackupJobPlans) Apply(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan) error {
	return checkBackupWritable(ctx, tx.(*tenantTx).queries, plan.Scope.InstallationID)
}

func resolveBackupJob(ctx context.Context, q *sqlgen.Queries, scope model.ScopeRef, action model.Action, id work.ID) (backupJobReview, error) {
	org, installation := postgresID(scope.OrganizationID), postgresID(scope.InstallationID)
	if action == BackupCreateAction {
		row, err := q.ReadBackupJobPolicy(ctx, sqlgen.ReadBackupJobPolicyParams{OrgID: org, InstallationID: installation, ID: postgresID(id)})
		if err != nil {
			return backupJobReview{}, backupJobLookup(err)
		}
		return backupJobReview{Policy: id, Destination: row.DestinationID.Bytes, Credential: row.CredentialVersionID.Bytes,
			PolicyGeneration: row.PolicyGeneration, DestinationGeneration: row.DestinationGeneration,
			RetentionDays: row.RetentionDays, Location: backupJobLocation(row.Endpoint, row.Bucket, row.Prefix)}, nil
	}
	artifact, err := q.ReadBackupJobArtifact(ctx, sqlgen.ReadBackupJobArtifactParams{OrgID: org, InstallationID: installation, ID: postgresID(id)})
	if err != nil {
		return backupJobReview{}, backupJobLookup(err)
	}
	if !artifact.ArchiveDestinationID.Valid || len(artifact.LocationDigest) != 32 ||
		len(artifact.ManifestDigest) != 32 || len(artifact.ArtifactDigest) != 32 {
		return backupJobReview{}, errcode.BACKUP001
	}
	destination, err := q.ReadBackupJobDestination(ctx, sqlgen.ReadBackupJobDestinationParams{
		OrgID: org, InstallationID: installation, ID: artifact.ArchiveDestinationID,
	})
	if err != nil {
		return backupJobReview{}, backupJobLookup(err)
	}
	location := backupJobLocation(destination.Endpoint, destination.Bucket, destination.Prefix)
	if location != work.Digest(artifact.LocationDigest) {
		return backupJobReview{}, errcode.BACKUP001
	}
	return backupJobReview{Backup: id, Policy: artifact.PolicyID.Bytes, Destination: artifact.ArchiveDestinationID.Bytes,
		Credential: destination.CredentialVersionID.Bytes, DestinationGeneration: destination.Generation, Location: location,
		Artifact: work.Digest(artifact.ArtifactDigest), Manifest: work.Digest(artifact.ManifestDigest)}, nil
}

func backupJobLookup(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.RES001
	}
	return databaseError("could not read backup execution input", err)
}

func backupJobLocation(endpoint, bucket, prefix string) work.Digest {
	return sha256.Sum256([]byte("codename/backup-location/v1\x00" + endpoint + "\x00" + bucket + "\x00" + prefix))
}

func checkBackupCheckpoint(ctx context.Context, q *sqlgen.Queries, install work.ID) error {
	installation := postgresID(install)
	profile, err := q.BackupIsolationProfile(ctx, installation)
	if err != nil {
		return databaseError("could not read backup isolation profile", err)
	}
	if profile == "evaluation" {
		return nil
	}
	at, err := q.BackupCheckpointVerifiedAt(ctx, installation)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !at.Valid {
		return errcode.BACKUP002
	}
	return databaseError("could not check recovery evidence", err)
}

func checkBackupDestinationEvidence(ctx context.Context, q *sqlgen.Queries, install work.ID, checked pgtype.Timestamptz) error {
	installation := postgresID(install)
	profile, err := q.BackupIsolationProfile(ctx, installation)
	if err != nil {
		return databaseError("could not read backup isolation profile", err)
	}
	if profile == "evaluation" {
		return nil
	}
	at, err := q.BackupCheckpointVerifiedAt(ctx, installation)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (!at.Valid || !checked.Valid || checked.Time.Before(at.Time)) {
		return errcode.BACKUP002
	}
	return databaseError("could not check backup destination evidence", err)
}

func (r *planRows) backupJobPresentation(ctx context.Context, plan model.ChangePlan) ([]byte, string, string, error) {
	if err := checkBackupWritable(ctx, r.queries, plan.Scope.InstallationID); err != nil {
		return nil, "", "", err
	}
	if plan.BaseGeneration != r.backupJobBase {
		return nil, "", "", errcode.PLAN003
	}
	kind := "BackupPolicy"
	if plan.Action == BackupVerifyAction {
		kind = "Backup"
	}
	return r.backupJobInput, "data", kind, nil
}
