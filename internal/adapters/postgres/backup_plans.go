package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"math"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// BackupConfiguration applies metadata-only changes in the approved tenant transaction.
type BackupConfiguration struct {
	Plans *PlanStore
}

func IsBackupConfiguration(action model.Action) bool {
	return action == "planBackupDestination" || action == "planBackupPolicySet"
}

type backupDestinationInput struct {
	BaseGeneration int64   `json:"baseGeneration"`
	Name           string  `json:"name"`
	Endpoint       string  `json:"endpoint"`
	Bucket         string  `json:"bucket"`
	Prefix         *string `json:"prefix,omitempty"`
	Credential     work.ID `json:"credentialRef"`
}

type backupPolicyInput struct {
	BaseGeneration int64  `json:"baseGeneration"`
	Name           string `json:"name"`
	Spec           struct {
		Target        work.ID         `json:"targetRef"`
		Destination   work.ID         `json:"destinationRef"`
		Schedule      string          `json:"schedule"`
		RetentionDays int32           `json:"retentionDays"`
		Checkpoint    json.RawMessage `json:"recoveryCheckpoint,omitempty"`
	} `json:"spec"`
}

type backupConfigReview struct {
	base, current int64
	path          string
	before, after any
	apply         func(context.Context, work.ID) (int64, error)
}

func (BackupConfiguration) Evaluate(ctx context.Context, tx ports.TenantTx, action model.Action,
	resource ports.ScopedResource, raw json.RawMessage) (PlanEvaluation, error) {
	db := tx.(*tenantTx)
	if resource.Scope != db.session.scope.Ref() || resource.Resource.ID != resource.Scope.OrganizationID {
		return PlanEvaluation{}, errcode.RES001
	}
	if err := requireBackupOwner(ctx, db); err != nil {
		return PlanEvaluation{}, err
	}
	review, err := reviewBackupConfiguration(ctx, db, action, raw)
	if err != nil {
		return PlanEvaluation{}, err
	}
	diff, err := review.difference()
	if err != nil {
		return PlanEvaluation{}, err
	}
	db.backupConfigBase = new(work.Generation(review.base))
	db.backupConfigDiff = &diff
	resource.Resource.Generation = work.Generation(review.current)
	payload, err := json.Marshal(diff)
	rule, _ := policy.Lookup(action)
	return PlanEvaluation{
		Resource: resource, Risk: rule.Risk, DiffDigest: sha256.Sum256(payload),
		Changes: []plans.ChangeUnit{{Target: resource.Resource.ID, Transition: action}},
	}, err
}

func checkBackupWritable(ctx context.Context, queries *sqlgen.Queries, install work.ID) error {
	locked, err := queries.BackupWritesLocked(ctx, postgresID(install))
	if err != nil {
		return databaseError("could not check installation write lock", err)
	}
	if locked {
		return errcode.PLATFORM002
	}
	return nil
}

func (s BackupConfiguration) Apply(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan) error {
	db := tx.(*tenantTx)
	if err := checkBackupWritable(ctx, db.queries, plan.Scope.InstallationID); err != nil {
		return err
	}
	if err := requireBackupOwner(ctx, db); err != nil {
		return err
	}
	rows, err := s.Plans.InTenant(tx)
	if err != nil {
		return err
	}
	meta, err := rows.Metadata(ctx, plan.ID)
	if err != nil {
		return err
	}
	review, err := reviewBackupConfiguration(ctx, db, plan.Action, meta.Input)
	if err != nil {
		return err
	}
	if review.current != review.base || work.Generation(review.current) != plan.BaseGeneration {
		return errcode.PLAN003
	}
	// Use the accepted plan ID as the immutable identity of a newly created row.
	count, err := review.apply(ctx, work.ID(plan.ID))
	if err != nil {
		return databaseError("could not apply backup configuration", err)
	}
	if count != 1 {
		return errcode.PLAN003
	}
	return nil
}

func reviewBackupConfiguration(ctx context.Context, db *tenantTx, action model.Action, raw json.RawMessage) (backupConfigReview, error) {
	switch string(action) {
	case "planBackupDestination":
		return reviewBackupDestination(ctx, db, raw)
	case "planBackupPolicySet":
		return reviewBackupPolicy(ctx, db, raw)
	default:
		return backupConfigReview{}, errcode.AUTH002
	}
}

func validBackupConfig(name string, base int64) bool {
	canonical, err := validate.DNSName(name)
	return err == nil && name == canonical && !strings.Contains(name, ".") && base >= 0 && base < math.MaxInt64
}

func reviewBackupDestination(ctx context.Context, db *tenantTx, raw json.RawMessage) (backupConfigReview, error) {
	var input backupDestinationInput
	if jsonv2.Unmarshal(raw, &input, jsonv2.RejectUnknownMembers(true)) != nil ||
		!validBackupConfig(input.Name, input.BaseGeneration) || input.Credential == (work.ID{}) {
		return backupConfigReview{}, errcode.REQ006
	}
	prefix := ""
	if input.Prefix != nil {
		prefix = *input.Prefix
	}
	endpoint, _, err := ports.BackupStorageScope(input.Endpoint, input.Bucket, prefix)
	if err != nil || len(prefix) > 128 {
		return backupConfigReview{}, errcode.REQ006
	}
	credential, err := db.SecretVersion(ctx, input.Credential)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, errcode.RES001) {
			return backupConfigReview{}, errcode.REQ006
		}
		return backupConfigReview{}, err
	}
	if credential.Purpose != "backup" {
		return backupConfigReview{}, errcode.REQ006
	}
	org, installation := db.org(), postgresID(db.session.scope.Ref().InstallationID)
	version := postgresID(input.Credential)
	conflict, err := db.queries.BackupCredentialBindingConflict(ctx, sqlgen.BackupCredentialBindingConflictParams{
		OrgID: org, CredentialVersionID: version, Endpoint: endpoint, Bucket: input.Bucket, Prefix: prefix,
	})
	if err != nil {
		return backupConfigReview{}, databaseError("could not check backup credential binding", err)
	}
	if conflict {
		return backupConfigReview{}, errcode.REQ006
	}
	row, err := db.queries.BackupDestinationByName(ctx, sqlgen.BackupDestinationByNameParams{OrgID: org, InstallationID: installation, Name: input.Name})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return backupConfigReview{}, databaseError("could not read backup destination", err)
	}
	type coordinates struct {
		Endpoint, Bucket, Prefix string
		CredentialRef            work.ID
	}
	review := backupConfigReview{
		base: input.BaseGeneration, current: row.Generation, path: "backupDestinations/" + input.Name,
		after: coordinates{endpoint, input.Bucket, prefix, input.Credential},
	}
	if row.ID.Valid {
		review.before = coordinates{row.Endpoint, row.Bucket, row.Prefix, row.CredentialVersionID.Bytes}
	}
	review.apply = func(ctx context.Context, id work.ID) (int64, error) {
		if !row.ID.Valid {
			return db.queries.InsertBackupDestination(ctx, sqlgen.InsertBackupDestinationParams{
				OrgID: org, InstallationID: installation, ID: postgresID(id), Name: input.Name,
				Endpoint: endpoint, Bucket: input.Bucket, Prefix: prefix, CredentialVersionID: version,
			})
		}
		return db.queries.UpdateBackupDestination(ctx, sqlgen.UpdateBackupDestinationParams{
			OrgID: org, InstallationID: installation, ID: row.ID, BaseGeneration: input.BaseGeneration,
			Endpoint: endpoint, Bucket: input.Bucket, Prefix: prefix, CredentialVersionID: version,
		})
	}
	return review, nil
}

func reviewBackupPolicy(ctx context.Context, db *tenantTx, raw json.RawMessage) (backupConfigReview, error) {
	var input backupPolicyInput
	install := db.session.scope.Ref().InstallationID
	if jsonv2.Unmarshal(raw, &input, jsonv2.RejectUnknownMembers(true)) != nil ||
		!validBackupConfig(input.Name, input.BaseGeneration) || input.Spec.Target != install ||
		input.Spec.Destination == (work.ID{}) || input.Spec.Schedule != "daily" ||
		input.Spec.RetentionDays < 1 || input.Spec.RetentionDays > 365 {
		return backupConfigReview{}, errcode.REQ006
	}
	org, installation := db.org(), postgresID(install)
	destination, err := db.queries.BackupDestinationForPolicy(ctx, sqlgen.BackupDestinationForPolicyParams{
		OrgID: org, InstallationID: installation, ID: postgresID(input.Spec.Destination),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return backupConfigReview{}, errcode.RES001
	}
	if err != nil {
		return backupConfigReview{}, lookupError(err)
	}
	profile, err := db.queries.BackupIsolationProfile(ctx, installation)
	if err != nil {
		return backupConfigReview{}, databaseError("could not read backup isolation profile", err)
	}
	// The deployment's separate local checkpoint verifier must supply standard-profile proof.
	if profile != "evaluation" || len(input.Spec.Checkpoint) != 0 {
		return backupConfigReview{}, errcode.BACKUP002
	}
	return reviewPolicyChange(ctx, db, org, installation, input, destination)
}

func reviewPolicyChange(ctx context.Context, db *tenantTx, org, installation pgtype.UUID, input backupPolicyInput,
	destination sqlgen.BackupDestinationForPolicyRow) (backupConfigReview, error) {
	row, err := db.queries.BackupPolicyByName(ctx, sqlgen.BackupPolicyByNameParams{OrgID: org, InstallationID: installation, Name: input.Name})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return backupConfigReview{}, databaseError("could not read backup policy", err)
	}
	type settings struct {
		DestinationRef        work.ID
		DestinationGeneration int64
		Schedule              string
		RetentionDays         int32
	}
	review := backupConfigReview{
		base: input.BaseGeneration, current: row.Generation, path: "backupPolicies/" + input.Name,
		after: settings{input.Spec.Destination, destination.Generation, input.Spec.Schedule, input.Spec.RetentionDays},
	}
	if row.ID.Valid {
		review.before = settings{row.DestinationID.Bytes, 0, row.Schedule, row.RetentionDays}
	}
	review.apply = func(ctx context.Context, id work.ID) (int64, error) {
		if !row.ID.Valid {
			return db.queries.InsertBackupPolicy(ctx, sqlgen.InsertBackupPolicyParams{
				OrgID: org, InstallationID: installation, ID: postgresID(id), Name: input.Name,
				DestinationID: destination.ID, Schedule: input.Spec.Schedule, RetentionDays: input.Spec.RetentionDays,
			})
		}
		return db.queries.UpdateBackupPolicy(ctx, sqlgen.UpdateBackupPolicyParams{
			OrgID: org, InstallationID: installation, ID: row.ID, BaseGeneration: input.BaseGeneration,
			DestinationID: destination.ID, Schedule: input.Spec.Schedule, RetentionDays: input.Spec.RetentionDays,
		})
	}
	return review, nil
}

func (r backupConfigReview) difference() (ports.PlanDifferenceRecord, error) {
	diff := ports.PlanDifferenceRecord{Component: r.path, Change: "add"}
	after, err := json.Marshal(r.after)
	if err != nil {
		return diff, err
	}
	diff.After = string(after)
	if r.before != nil {
		before, err := json.Marshal(r.before)
		if err != nil {
			return diff, err
		}
		diff.Before, diff.Change = string(before), "replace"
	}
	return diff, nil
}
