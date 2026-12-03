package bootstrap

import (
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

const backupProbeSocket = "CODENAME_BACKUP_PROBE_SOCKET"

func configuredBackupProbe() (ports.BackupDestinationVerifier, error) {
	if os.Getenv(backupProbeSocket) == "" {
		return nil, nil
	}
	endpoint, err := backupProbeEndpoint("CODENAME_BACKUP_WORKER_UID")
	if err != nil {
		return nil, err
	}
	return cpipc.NewBackupProbeClient(endpoint)
}

func backupProbeEndpoint(uidVar string) (cpipc.Endpoint, error) {
	path := os.Getenv(backupProbeSocket)
	uid, err := strconv.ParseUint(os.Getenv(uidVar), 10, 32)
	if err != nil {
		return cpipc.Endpoint{}, cpipc.ErrConfig
	}
	endpoint := cpipc.Endpoint{Path: path, PeerUID: uint32(uid)}
	return endpoint, endpoint.Validate()
}

func runBackupProbeRole(ctx context.Context, output io.Writer) int {
	if err := serveBackupProbe(ctx); err != nil {
		_, _ = io.WriteString(output, "backup probe worker startup or serving failed\n")
		return 1
	}
	return 0
}

func serveBackupProbe(ctx context.Context) error {
	endpoint, err := backupProbeEndpoint("CODENAME_BACKUP_API_UID")
	if err != nil {
		return err
	}
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if err != nil {
		return err
	}
	raw, err := readAPISecret(os.Getenv("CODENAME_BACKUP_KEY_FILE"), 8192)
	if err != nil {
		return err
	}
	key := secretvalue.New(raw)
	clear(raw)
	keys, err := secrets.NewBackupKeyring(key)
	key.Destroy()
	if err != nil {
		return err
	}
	dsn, err := readAPISecret(os.Getenv("CODENAME_DATABASE_DSN_FILE"), 4096)
	if err != nil {
		return err
	}
	store, err := postgres.OpenWorker(ctx, strings.TrimSpace(string(dsn)), installation, 4, postgres.DefaultLeaseTTL)
	clear(dsn)
	if err != nil {
		return err
	}
	defer store.Close()
	probe := backupProbeWorker(store, keys, egress.New())
	rpc, err := cpipc.StartBackupProbe(ctx, endpoint, probe)
	if err != nil {
		return err
	}
	return rpc.Wait()
}

func backupProbeWorker(store *postgres.Store, keys *secrets.StorageKeyring, outbound ports.Egress) ports.BackupDestinationVerifier {
	return func(ctx context.Context, probe ports.BackupProbe) (ports.BackupProbeResult, error) {
		return store.ProbeBackupDestination(ctx, probe, func(ctx context.Context, grant postgres.BackupProbeGrant) error {
			return keys.WithBackupCredential(grant.Scope, grant.Version, grant.Payload, func(value []byte) error {
				return verifyBackupStorage(ctx, outbound, grant, value)
			})
		})
	}
}

type backupStorageCredential struct {
	Region       string `json:"region"`
	Account      string `json:"account,omitempty"`
	AccessKeyID  string `json:"access_key_id"`
	SecretKey    string `json:"secret_key"`
	SessionToken string `json:"session_token,omitempty"`
}

func verifyBackupStorage(ctx context.Context, outbound ports.Egress, grant postgres.BackupProbeGrant, value []byte) error {
	var credential backupStorageCredential
	if jsonv2.Unmarshal(value, &credential, jsonv2.RejectUnknownMembers(true)) != nil || credential.SecretKey == "" {
		return backup.ErrStorage
	}
	key := secretvalue.New([]byte(credential.SecretKey))
	defer key.Destroy()
	var token secretvalue.Value
	if credential.SessionToken != "" {
		token = secretvalue.New([]byte(credential.SessionToken))
		defer token.Destroy()
	}
	store, err := backup.NewS3(outbound, backup.S3Config{
		Endpoint: grant.Endpoint, Bucket: grant.Bucket, Prefix: grant.Prefix, Region: credential.Region,
		Account: credential.Account, AccessKeyID: credential.AccessKeyID, SecretKey: key, SessionToken: token,
	})
	if err != nil {
		return err
	}
	return store.Verify(ctx)
}
