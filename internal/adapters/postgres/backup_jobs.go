package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type BackupJob struct {
	action  model.Action
	review  backupJobReview
	subject work.ID
	key     ports.StepKey
	digest  work.Digest
}

func (s *Store) FindBackupJob(ctx context.Context, notice ports.DispatchNotice, holder work.ID) (BackupJob, bool, error) {
	job := BackupJob{key: ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID,
		Step: notice.Step, TrustGeneration: notice.TrustGeneration, HolderID: holder}}
	if notice.Step != 1 || notice.TrustGeneration == 0 {
		return job, false, nil
	}
	err := s.inWorkerTx(ctx, notice.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := q.FindBackupJob(ctx, sqlgen.FindBackupJobParams{
			InstallationID: postgresID(s.installation), OrgID: postgresID(notice.OrganizationID),
			OperationID: postgresID(work.ID(notice.OperationID)), TrustGeneration: signedStepGeneration(uint64(notice.TrustGeneration)),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not resolve backup work", err)
		}
		job.action, job.subject, job.digest = model.Action(row.Action), row.SubjectID.Bytes, digestValue(row.OPlanDigest)
		var review []backupJobReview
		if err := json.Unmarshal(row.SanitizedDiff, &review); err != nil || len(review) != 1 || job.digest == (work.Digest{}) {
			return errcode.WORK001
		}
		job.review = review[0]
		return nil
	})
	return job, job.action != "", err
}

func (s *Store) StartBackupJob(ctx context.Context, job BackupJob) (ports.LeaseFence, BackupProbeGrant, error) {
	var grant BackupProbeGrant
	if err := s.EnsureStep(ctx, job.key, job.digest, work.ID{}, work.ID{}); err != nil {
		// EnsureStep checks the operation before loading its existing receipt.
		if errors.Is(err, errcode.WORK003) {
			return ports.LeaseFence{}, grant, ErrAlreadyDone
		}
		return ports.LeaseFence{}, grant, err
	}
	fence, err := s.Acquire(ctx, job.key)
	if err != nil {
		return fence, grant, err
	}
	var held bool
	err = s.inWorkerTx(ctx, job.key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		state, err := s.lockOperation(ctx, q, job.key)
		if err != nil {
			return err
		}
		if err := s.checkBackupLease(ctx, q, fence); err != nil {
			return err
		}
		reason, err := s.backupJobHoldReason(ctx, q, job, state.Phase)
		if err != nil {
			return err
		}
		if reason != "" {
			held = true
			return holdBackupJob(ctx, q, job.key, reason)
		}
		grant, err = s.loadBackupJobGrant(ctx, q, job)
		if err != nil {
			if errors.Is(err, errcode.RES001) || errors.Is(err, errcode.BACKUP002) {
				held = true
				return holdBackupJob(ctx, q, job.key, "policy-changed")
			}
			return err
		}
		return s.recordBackupJobStarted(ctx, q, job)
	})
	if err == nil && held {
		err = errcode.WORK002
	}
	return fence, grant, err
}

func (s *Store) checkBackupLease(ctx context.Context, q *sqlgen.Queries, fence ports.LeaseFence) error {
	step, err := q.LockStep(ctx, stepParams(fence.Key))
	if err != nil {
		return databaseError("could not lock backup step", err)
	}
	if !sameLease(step, fence) {
		return ErrFenceLost
	}
	return nil
}

func (s *Store) backupJobHoldReason(ctx context.Context, q *sqlgen.Queries, job BackupJob, phase sqlgen.OperationPhase) (string, error) {
	if phase != sqlgen.OperationPhaseQueued {
		return "result-unknown", nil
	}
	reason, err := checkBackupAuthority(ctx, q, job.key)
	if reason != "" || err != nil {
		return reason, err
	}
	live, err := resolveBackupJob(ctx, q, s.backupJobScope(job), job.action, job.subject)
	if errors.Is(err, errcode.BACKUP001) || errors.Is(err, errcode.RES001) || err == nil && live != job.review {
		return "policy-changed", nil
	}
	return "", err
}

func checkBackupAuthority(ctx context.Context, q *sqlgen.Queries, key ports.StepKey) (string, error) {
	org, operation := postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID))
	principal, err := q.ReadBackupJobPrincipal(ctx, sqlgen.ReadBackupJobPrincipalParams{OrgID: org, OperationID: operation})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !principal.Valid {
		return "principal-revoked", nil
	}
	if err != nil {
		return "", databaseError("could not read backup authorization subject", err)
	}
	if err := q.BindIdentitySubject(ctx, principal); err != nil {
		return "", databaseError("could not bind backup authorization subject", err)
	}
	reason, err := q.CheckBackupJobAuthority(ctx, sqlgen.CheckBackupJobAuthorityParams{OrgID: org, ID: operation})
	return reason, databaseError("could not recheck backup authorization", err)
}

func (s *Store) backupJobScope(job BackupJob) model.ScopeRef {
	return model.ScopeRef{InstallationID: s.installation, OrganizationID: job.key.OrganizationID}
}

func (s *Store) loadBackupJobGrant(ctx context.Context, q *sqlgen.Queries, job BackupJob) (BackupProbeGrant, error) {
	if err := checkBackupCheckpoint(ctx, q, s.installation); err != nil {
		return BackupProbeGrant{}, err
	}
	grant, err := readBackupProbeGrant(ctx, q, sqlgen.ReadBackupProbeParams{
		OrgID: postgresID(job.key.OrganizationID), InstallationID: postgresID(s.installation), ID: postgresID(job.review.Destination),
		Generation: job.review.DestinationGeneration,
	})
	if err != nil {
		return BackupProbeGrant{}, err
	}
	if grant.Version.VersionID != job.review.Credential ||
		backupJobLocation(grant.Endpoint, grant.Bucket, grant.Prefix) != job.review.Location {
		return BackupProbeGrant{}, errcode.RES001
	}
	return grant, nil
}

func (s *Store) recordBackupJobStarted(ctx context.Context, q *sqlgen.Queries, job BackupJob) error {
	phase := sqlgen.OperationPhaseVerify
	if job.action == BackupCreateAction {
		phase = sqlgen.OperationPhasePublish
		count, err := q.InsertRunningBackup(ctx, sqlgen.InsertRunningBackupParams{
			OrgID: postgresID(job.key.OrganizationID), ID: postgresID(work.ID(job.key.OperationID)), InstallationID: postgresID(s.installation),
			PolicyID: postgresID(job.review.Policy), ArchiveDestinationID: postgresID(job.review.Destination),
			LocationDigest: job.review.Location[:], RetentionDays: job.review.RetentionDays,
		})
		if err := affected("could not begin backup archive", count, err); err != nil {
			return err
		}
	}
	if err := settleStep(ctx, q, job.key, phase, ""); err != nil {
		return err
	}
	return backupJobAudit(ctx, q, job.key, "allowed", []byte(`{"stage":"started"}`))
}

func (b BackupJob) IsVerification() bool { return b.action == BackupVerifyAction }

func (s *Store) HoldUnknownBackupJob(ctx context.Context, job BackupJob, fence ports.LeaseFence) error {
	return s.inWorkerTx(ctx, fence.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		if _, err := s.lockOperation(ctx, q, fence.Key); err != nil {
			return err
		}
		if err := s.checkBackupLease(ctx, q, fence); err != nil {
			return err
		}
		return holdBackupJob(ctx, q, job.key, "result-unknown")
	})
}

func (b BackupJob) ArchiveRequest(grant BackupProbeGrant, proof work.Digest) ports.BackupArchiveRequest {
	return ports.BackupArchiveRequest{Installation: grant.Scope.InstallationID, Organization: grant.Scope.OrganizationID,
		Operation: work.ID(b.key.OperationID), Destination: b.review.Destination, Credential: b.review.Credential,
		CredentialProof: proof, Artifact: b.review.Artifact, Manifest: b.review.Manifest}
}

func (s *Store) RenewBackupJob(ctx context.Context, job BackupJob, fence ports.LeaseFence) (ports.LeaseFence, error) {
	var renewed ports.LeaseFence
	var held bool
	err := s.inWorkerTx(ctx, job.key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		var err error
		renewed, err = s.renewStep(ctx, q, fence)
		if err != nil {
			return err
		}
		reason, err := checkBackupAuthority(ctx, q, job.key)
		if err != nil {
			return err
		}
		if reason == "" {
			reason, err = s.checkLiveBackupJob(ctx, q, job)
			if err != nil {
				return err
			}
		}
		if reason != "" {
			held = true
			return holdBackupJob(ctx, q, job.key, reason)
		}
		return nil
	})
	if err == nil && held {
		err = errcode.WORK002
	}
	return renewed, err
}

func (s *Store) checkLiveBackupJob(ctx context.Context, q *sqlgen.Queries, job BackupJob) (string, error) {
	review, err := resolveBackupJob(ctx, q, s.backupJobScope(job), job.action, job.subject)
	if errors.Is(err, errcode.RES001) || errors.Is(err, errcode.BACKUP001) || err == nil && review != job.review {
		return "policy-changed", nil
	}
	if err != nil {
		return "", err
	}
	_, err = s.loadBackupJobGrant(ctx, q, job)
	if errors.Is(err, errcode.RES001) || errors.Is(err, errcode.BACKUP002) {
		return "policy-changed", nil
	}
	return "", err
}

func (s *Store) FinishBackupJob(ctx context.Context, job BackupJob, fence ports.LeaseFence,
	output ports.BackupArchiveResult, result error) error {
	return s.inWorkerTx(ctx, job.key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		step, err := s.lockStep(ctx, q, job.key)
		if err != nil {
			return err
		}
		if !sameLease(step, fence) {
			return ErrFenceLost
		}
		if reason, err := checkBackupAuthority(ctx, q, job.key); err != nil {
			return err
		} else if reason != "" {
			return holdBackupJob(ctx, q, job.key, reason)
		}
		reason, err := s.checkLiveBackupJob(ctx, q, job)
		if err != nil {
			return err
		}
		if reason != "" {
			return holdBackupJob(ctx, q, job.key, reason)
		}
		if result == nil && !job.validOutput(output) {
			result = errcode.BACKUP001
		}
		if err := s.recordBackupJobResult(ctx, q, job, output, result); err != nil {
			return err
		}
		receipt := ports.StepReceipt{WorkDigest: fence.WorkDigest, Result: runtime.Receipt{Outcome: runtime.OutcomeObserved}}
		if err := finishStep(ctx, q, fence, receipt, false); err != nil {
			return err
		}
		return settleBackupJob(ctx, q, job.key, result)
	})
}

func (b BackupJob) validOutput(output ports.BackupArchiveResult) bool {
	if b.IsVerification() {
		return output.Artifact == b.review.Artifact && output.Manifest == b.review.Manifest
	}
	return output.Artifact != (work.Digest{}) && output.Manifest != (work.Digest{})
}

func (s *Store) recordBackupJobResult(ctx context.Context, q *sqlgen.Queries, job BackupJob, output ports.BackupArchiveResult, result error) error {
	org, install := postgresID(job.key.OrganizationID), postgresID(s.installation)
	if job.action == BackupCreateAction {
		params := sqlgen.FinishBackupArchiveParams{OrgID: org, InstallationID: install,
			OperationID: postgresID(work.ID(job.key.OperationID)), Phase: "Failed"}
		if result == nil {
			params.Phase = "Succeeded"
			params.ArtifactDigest, params.ManifestDigest = output.Artifact[:], output.Manifest[:]
			params.ObjectKey = pgtype.Text{String: "archives/" + output.Artifact.String() + "/manifest", Valid: true}
		}
		count, err := q.FinishBackupArchive(ctx, params)
		return affected("could not record backup archive", count, err)
	}
	return recordBackupVerification(ctx, q, org, install, job, result)
}

func recordBackupVerification(ctx context.Context, q *sqlgen.Queries, org, install pgtype.UUID, job BackupJob, failure error) error {
	id := postgresID(job.review.Backup)
	params := sqlgen.RecordBackupVerificationParams{OrgID: org, BackupID: id, OperationID: postgresID(work.ID(job.key.OperationID))}
	phase := "Verified"
	if failure != nil {
		code := backupFailureCode(failure)
		params.ResultCode = pgtype.Text{String: string(code), Valid: true}
		if code == errcode.BACKUP001 {
			phase = "VerifyFailed"
		} else {
			phase = ""
		}
	} else {
		params.ObservedDigest = job.review.Artifact[:]
	}
	count, err := q.RecordBackupVerification(ctx, params)
	if err := affected("could not record backup verification", count, err); err != nil {
		return err
	}
	if phase == "" {
		return nil
	}
	count, err = q.FinishBackupVerification(ctx, sqlgen.FinishBackupVerificationParams{
		OrgID: org, InstallationID: install, ID: id, Phase: phase, ArtifactDigest: job.review.Artifact[:],
	})
	return affected("could not update verified backup", count, err)
}

func holdBackupJob(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, reason string) error {
	if err := settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, reason); err != nil {
		return err
	}
	fields, err := json.Marshal(map[string]string{"reason": reason})
	if err != nil {
		return err
	}
	return backupJobAudit(ctx, q, key, "denied", fields)
}

func settleBackupJob(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, failure error) error {
	phase, result, fields := sqlgen.OperationPhaseSucceeded, "completed", []byte(`{}`)
	if failure != nil {
		phase, result = sqlgen.OperationPhaseFailed, "failed"
		fields, _ = json.Marshal(map[string]errcode.Code{"code": backupFailureCode(failure)})
	}
	if err := settleStep(ctx, q, key, phase, ""); err != nil {
		return err
	}
	return backupJobAudit(ctx, q, key, result, fields)
}

func backupJobAudit(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, result string, fields []byte) error {
	return databaseError("could not audit backup work", q.WriteBackupJobAudit(ctx, sqlgen.WriteBackupJobAuditParams{
		OrgID: postgresID(key.OrganizationID), ID: postgresID(work.ID(key.OperationID)), Result: result, SafeFields: fields,
	}))
}

func backupFailureCode(err error) errcode.Code {
	if errcode.Of(err) == errcode.BACKUP001 {
		return errcode.BACKUP001
	}
	return errcode.WORK002
}
