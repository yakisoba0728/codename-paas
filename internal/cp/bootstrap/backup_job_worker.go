//go:build linux

package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	local "github.com/codename-dev/codename/internal/cp/local/recovery"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const backupExecutorSocket = "CODENAME_BACKUP_EXECUTOR_SOCKET"

type backupJobWorker struct {
	store    *postgres.Store
	keys     *workerSecretKeys
	outbound ports.Egress
	execute  ports.BackupArchiveExecutor
	holder   work.ID
	socket   string
}

func (w backupJobWorker) handle(ctx context.Context, notice ports.DispatchNotice) error {
	job, found, err := w.store.FindBackupJob(ctx, notice, w.holder)
	if err != nil || !found {
		return err
	}
	if w.execute == nil || !backupArchiveArmed(w.socket, job.IsVerification()) {
		return postgres.ErrLeaseBusy
	}
	fence, grant, err := w.store.StartBackupJob(ctx, job)
	if err != nil {
		return err
	}
	wait, cancel := context.WithCancel(ctx)
	defer cancel()
	workDone := make(chan backupJobOutcome, 1)
	go func() {
		output, err := w.executeJob(wait, job, grant)
		workDone <- backupJobOutcome{output: output, err: err}
	}()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case outcome := <-workDone:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(outcome.err, cpipc.ErrUnavailable) {
				return w.store.HoldUnknownBackupJob(ctx, job, fence)
			}
			return w.store.FinishBackupJob(ctx, job, fence, outcome.output, outcome.err)
		case <-ticker.C:
			fence, err = w.store.RenewBackupJob(ctx, job, fence)
			if err != nil {
				cancel()
				<-workDone
				return err
			}
		case <-ctx.Done():
			cancel()
			<-workDone
			return ctx.Err()
		}
	}
}

func backupArchiveArmed(path string, verify bool) bool {
	info, err := os.Lstat(cpipc.BackupArchiveSocket(path, verify))
	return err == nil && info.Mode()&os.ModeSocket != 0
}

type backupJobOutcome struct {
	output ports.BackupArchiveResult
	err    error
}

// Both checkpoint comparison and the local executor use the active approved
// credential version. The proof crosses only the authenticated local socket.
type backupArchiveCredential struct {
	Installation work.ID `json:"installation"`
	Organization work.ID `json:"organization"`
	Destination  work.ID `json:"destination"`
	Credential   work.ID `json:"credential_version"`
	Endpoint     string  `json:"endpoint"`
	Bucket       string  `json:"bucket"`
	Prefix       string  `json:"prefix,omitempty"`
	backupStorageCredential
}

func (c backupArchiveCredential) proof(input ports.BackupArchiveRequest) (work.Digest, error) {
	endpoint, _, err := ports.BackupStorageScope(c.Endpoint, c.Bucket, c.Prefix)
	if err != nil {
		return work.Digest{}, err
	}
	c.Endpoint = endpoint
	raw, err := json.Marshal(struct {
		Credential         backupArchiveCredential
		Operation          work.ID
		Artifact, Manifest work.Digest
	}{c, input.Operation, input.Artifact, input.Manifest})
	if err != nil {
		return work.Digest{}, err
	}
	defer clear(raw)
	digest := sha256.New()
	_, _ = digest.Write([]byte("codename/backup-credential-binding/v1\x00"))
	_, _ = digest.Write(raw)
	return work.Digest(digest.Sum(nil)), nil
}

func archiveCredentialBinding(grant postgres.BackupProbeGrant, config backupStorageCredential) backupArchiveCredential {
	return backupArchiveCredential{
		Installation: grant.Scope.InstallationID, Organization: grant.Scope.OrganizationID,
		Destination: grant.Destination, Credential: grant.Version.VersionID,
		Endpoint: grant.Endpoint, Bucket: grant.Bucket, Prefix: grant.Prefix, backupStorageCredential: config,
	}
}

func (w backupJobWorker) executeJob(ctx context.Context, job postgres.BackupJob, grant postgres.BackupProbeGrant) (ports.BackupArchiveResult, error) {
	var input ports.BackupArchiveRequest
	err := w.keys.current.Load().WithBackupCredential(grant.Scope, grant.Version, grant.Payload, func(value []byte) error {
		config, err := parseBackupStorageCredential(value)
		if err != nil {
			return err
		}
		credential := archiveCredentialBinding(grant, config)
		if err := checkBackupSeparation(w.outbound, credential, grant.Checkpoint, grant.Evaluation); err != nil {
			return err
		}
		input = job.ArchiveRequest(grant, work.Digest{})
		input.CredentialProof, err = credential.proof(input)
		return err
	})
	if err != nil {
		return ports.BackupArchiveResult{}, err
	}
	return w.execute(ctx, input)
}

func checkBackupSeparation(outbound ports.Egress, credential backupArchiveCredential, location recovery.CheckpointLocation, evaluation bool) error {
	if location.VerifiedAt.IsZero() {
		if evaluation {
			return nil
		}
		return errcode.BACKUP002
	}
	checkpoint, release, err := checkpointRemoteFromFile(local.CheckpointPath, os.Geteuid(), credential.Installation, outbound, location)
	if err != nil {
		return errcode.BACKUP002
	}
	defer release()
	store, releaseBackup, err := openBackupStorage(outbound, credential.Endpoint, credential.Bucket,
		credential.Prefix, credential.backupStorageCredential)
	if err != nil {
		return err
	}
	defer releaseBackup()
	if !checkpoint.SeparateFrom(store) {
		return errcode.RECOVERY002
	}
	return nil
}
