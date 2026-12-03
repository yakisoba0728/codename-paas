//go:build linux

package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	local "github.com/codename-dev/codename/internal/cp/local/recovery"
	"github.com/codename-dev/codename/internal/cp/worker"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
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

func runBackupWorkerRole(ctx context.Context, output io.Writer, keys *workerSecretKeys) int {
	if err := serveBackupWorker(ctx, output, keys); err != nil && ctx.Err() == nil {
		_, _ = io.WriteString(output, "backup worker startup or serving failed\n")
		return 1
	}
	return 0
}

func serveBackupWorker(ctx context.Context, output io.Writer, keys *workerSecretKeys) error {
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if err != nil {
		return err
	}
	dsn, err := readAPISecret(os.Getenv("CODENAME_DATABASE_DSN_FILE"), 4096)
	if err != nil {
		return err
	}
	store, err := postgres.OpenWorker(ctx, strings.TrimSpace(string(dsn)), installation, 8, postgres.DefaultLeaseTTL)
	clear(dsn)
	if err != nil {
		return err
	}
	defer store.Close()
	return runBackupWorkerServices(ctx, output, store, installation, keys)
}

func runBackupWorkerServices(ctx context.Context, output io.Writer, store *postgres.Store, installation work.ID,
	keys *workerSecretKeys) error {
	if err := loadWorkerSecretKeys(ctx, store, installation, keys); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	outbound := egress.New()
	replication := checkpointReplication(ctx, store, installation, output)
	tasks := []func() error{func() error {
		return runConfiguredWorker(ctx, installation, os.Getenv("CODENAME_DATABASE_DSN_FILE"), replication.Run)
	}}
	edge, err := configuredEdgeWorker(ctx, store, installation)
	if err != nil {
		return err
	}
	if edge != nil {
		tasks = append(tasks, edge.Wait)
	}
	if os.Getenv(backupProbeSocket) != "" {
		endpoint, err := backupProbeEndpoint("CODENAME_BACKUP_API_UID")
		if err != nil {
			return err
		}
		rpc, err := cpipc.StartBackupProbe(ctx, endpoint, backupProbeWorker(store, keys, outbound))
		if err != nil {
			return err
		}
		tasks = append(tasks, rpc.Wait)
	}
	if path := os.Getenv(backupExecutorSocket); path != "" {
		task, err := backupQueueTask(ctx, store, keys, outbound, installation, path)
		if err != nil {
			return err
		}
		tasks = append(tasks, task)
	}
	inspection, err := configuredRegistryWorker(ctx, store, installation, keys)
	if err != nil {
		return err
	}
	if inspection != nil {
		tasks = append(tasks, inspection.Wait)
	}
	done := make(chan error, len(tasks))
	for _, run := range tasks {
		go func() {
			done <- run()
			cancel()
		}()
	}
	var failures []error
	for range tasks {
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func backupQueueTask(ctx context.Context, store *postgres.Store, keys *workerSecretKeys,
	outbound ports.Egress, installation work.ID, path string) (func() error, error) {
	execute, err := cpipc.NewBackupArchiveClient(path)
	if err != nil {
		return nil, err
	}
	dispatcher, err := queue.NewRiver(store.QueuePool(), store.DispatchBinder, queue.RiverConfig{BackupOnly: true})
	if err != nil {
		return nil, err
	}
	runner := backupJobWorker{store: store, keys: keys, outbound: outbound, execute: execute, holder: installation, socket: path}
	loop := worker.Worker{Dispatcher: dispatcher, Outbox: store, Handle: runner.handle, Interval: time.Second}
	return func() error { return loop.Run(ctx) }, nil
}
