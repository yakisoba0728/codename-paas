//go:build linux

package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	local "github.com/codename-dev/codename/internal/cp/local/recovery"
	"github.com/codename-dev/codename/internal/cp/worker"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/log"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/egress"
)

type checkpointCredentials struct {
	Region       string `json:"region"`
	Account      string `json:"account"`
	AccessKeyID  string `json:"access_key_id"`
	SecretKey    string `json:"secret_key"`
	SessionToken string `json:"session_token,omitempty"`
}

type checkpointCredentialFile struct {
	Installation work.ID `json:"installation"`
	Organization work.ID `json:"organization"`
	Endpoint     string  `json:"endpoint"`
	Bucket       string  `json:"bucket"`
	checkpointCredentials
}

func (c checkpointCredentialFile) matches(installation work.ID, location recovery.CheckpointLocation) bool {
	return c.Installation == installation && c.Organization == location.Organization &&
		c.Endpoint == location.Endpoint && c.Bucket == location.Bucket
}

func openCheckpointRemote(outbound ports.Egress, c checkpointCredentialFile) (*backup.S3, func(), error) {
	if c.SecretKey == "" {
		return nil, nil, local.ErrCheckpointCredential
	}
	secret := secretvalue.New([]byte(c.SecretKey))
	var session secretvalue.Value
	if c.SessionToken != "" {
		session = secretvalue.New([]byte(c.SessionToken))
	}
	closeKeys := func() {
		secret.Destroy()
		session.Destroy()
	}
	store, err := backup.NewS3(outbound, backup.S3Config{
		Endpoint: c.Endpoint, Bucket: c.Bucket, Prefix: "codename/" + c.Installation.String(),
		Region: c.Region, Account: c.Account, AccessKeyID: c.AccessKeyID, SecretKey: secret, SessionToken: session,
	})
	if err != nil {
		closeKeys()
		return nil, nil, local.ErrCheckpointCredential
	}
	return store, closeKeys, nil
}

func readCheckpointGeneration(path string, uid int, generation uint64) ([]byte, error) {
	raw, err := local.ReadCheckpointCredential(local.CheckpointCredentialPath(path, generation), uid)
	if generation == 1 && errors.Is(err, os.ErrNotExist) {
		return local.ReadCheckpointCredential(path, uid)
	}
	return raw, err
}

func checkpointRemoteFromFile(path string, uid int, installation work.ID, outbound ports.Egress, location recovery.CheckpointLocation) (*backup.S3, func(), error) {
	raw, err := readCheckpointGeneration(path, uid, location.CredentialGeneration)
	if err != nil {
		return nil, nil, err
	}
	defer clear(raw)
	var credential checkpointCredentialFile
	if json.Unmarshal(raw, &credential) != nil || !credential.matches(installation, location) {
		return nil, nil, local.ErrCheckpointCredential
	}
	return openCheckpointRemote(outbound, credential)
}

func checkpointReplication(ctx context.Context, store *postgres.Store, installation work.ID, output io.Writer) *worker.CheckpointWorker {
	logger := log.New(output, slog.LevelInfo, redact.Redactor{})
	outbound := egress.New()
	return &worker.CheckpointWorker{
		Installation: installation, Source: store, Lock: store.WithCheckpointReplication,
		Open: func(location recovery.CheckpointLocation) (recovery.CheckpointEndpoint, func(), error) {
			return checkpointRemoteFromFile(local.CheckpointPath, os.Geteuid(), installation, outbound, location)
		},
		IsConflict: func(err error) bool { return errors.Is(err, backup.ErrObjectConflict) },
		Watch: func(message string) {
			logger.Write(ctx, slog.LevelInfo, message, log.Fields{Component: "worker"})
		},
	}
}

func runCheckpointWorkerRole(ctx context.Context, output io.Writer) int {
	id, file := os.Getenv("CODENAME_INSTALLATION_ID"), os.Getenv("CODENAME_DATABASE_DSN_FILE")
	if id == "" && file == "" && os.Getenv("CODENAME_REGISTRY_INSPECTION_SOCKET") == "" &&
		os.Getenv("CODENAME_REGISTRY_INSPECTION_API_UID") == "" {
		log.WaitForShutdown(ctx, output, "worker")
		return 0
	}
	if os.Getenv(wrappedKeysEnv) != "" {
		files := keyFiles("/etc/codename", os.Geteuid(), 0)
		if _, _, err := files.workerKeys(); err != nil {
			return checkpointWorkerError(output)
		}
	}
	installation, err := work.ParseID(id)
	if err != nil {
		return checkpointWorkerError(output)
	}
	store, err := openCheckpointDB(ctx, file, postgres.Worker)
	if err != nil {
		return checkpointWorkerError(output)
	}
	defer store.Close()
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	inspection, err := configuredRegistryWorker(run, store, installation)
	if err != nil {
		_, _ = io.WriteString(output, "registry inspection worker startup failed\n")
		return 1
	}
	replication := checkpointReplication(run, store, installation, output)
	serve := func(ctx context.Context) error {
		return runConfiguredWorker(ctx, installation, file, replication.Run)
	}
	if err := serveAPI(run, cancel, serve, inspection); err != nil {
		return checkpointWorkerError(output)
	}
	return 0
}

func checkpointWorkerError(output io.Writer) int {
	_, _ = io.WriteString(output, "checkpoint worker startup or serving failed\n")
	return 1
}

func openCheckpointDB(ctx context.Context, path string, role postgres.Role) (*postgres.Store, error) {
	data, err := readAPISecret(path, 4096)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return postgres.Open(ctx, strings.TrimSpace(string(data)), role, 2)
}
