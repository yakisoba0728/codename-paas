package bootstrap

import (
	"context"
	jsonv2 "encoding/json/v2"
	"os"
	"strconv"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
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

func backupProbeWorker(store *postgres.Store, keys *secrets.StorageKeyring, outbound ports.Egress) ports.BackupDestinationVerifier {
	return func(ctx context.Context, probe ports.BackupProbe) (ports.BackupProbeResult, error) {
		return store.ProbeBackupDestination(ctx, probe, func(ctx context.Context, grant postgres.BackupProbeGrant) error {
			return keys.WithBackupCredential(grant.Scope, grant.Version, grant.Payload, func(value []byte) error {
				credential, err := parseBackupStorageCredential(value)
				if err != nil {
					return err
				}
				binding := archiveCredentialBinding(grant, credential)
				if err := checkBackupSeparation(outbound, binding, grant.Checkpoint, grant.Evaluation); err != nil {
					return err
				}
				return probeBackupStorage(ctx, outbound, grant, credential)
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

func parseBackupStorageCredential(value []byte) (backupStorageCredential, error) {
	var credential backupStorageCredential
	if jsonv2.Unmarshal(value, &credential, jsonv2.RejectUnknownMembers(true)) != nil || credential.SecretKey == "" {
		return credential, backup.ErrStorage
	}
	return credential, nil
}

func verifyBackupStorage(ctx context.Context, outbound ports.Egress, grant postgres.BackupProbeGrant, value []byte) error {
	credential, err := parseBackupStorageCredential(value)
	if err != nil {
		return err
	}
	return probeBackupStorage(ctx, outbound, grant, credential)
}

func probeBackupStorage(ctx context.Context, outbound ports.Egress, grant postgres.BackupProbeGrant, credential backupStorageCredential) error {
	store, release, err := openBackupStorage(outbound, grant.Endpoint, grant.Bucket, grant.Prefix, credential)
	if err != nil {
		return err
	}
	defer release()
	return store.Verify(ctx)
}

func openBackupStorage(outbound ports.Egress, endpoint, bucket, prefix string, credential backupStorageCredential) (*backup.S3, func(), error) {
	key := secretvalue.New([]byte(credential.SecretKey))
	var token secretvalue.Value
	if credential.SessionToken != "" {
		token = secretvalue.New([]byte(credential.SessionToken))
	}
	release := func() {
		key.Destroy()
		token.Destroy()
	}
	store, err := backup.NewS3(outbound, backup.S3Config{
		Endpoint: endpoint, Bucket: bucket, Prefix: prefix, Region: credential.Region,
		Account: credential.Account, AccessKeyID: credential.AccessKeyID, SecretKey: key, SessionToken: token,
	})
	if err != nil {
		release()
		return nil, nil, err
	}
	return store, release, nil
}
