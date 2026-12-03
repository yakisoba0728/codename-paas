//go:build linux

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math"
	"os"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	local "github.com/codename-dev/codename/internal/cp/local/recovery"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/egress"
)

func replayLocalCheckpoints(ctx context.Context, store *postgres.Store, service *postgres.RecoveryStore, installation work.ID,
	options restoreReplayOptions,
) error {
	if options.kit == "" {
		return errUsage
	}
	key, err := readCheckpointKitKey(options.kit)
	if err != nil {
		return err
	}
	return store.WithCheckpointDestination(ctx, installation, func(ctx context.Context) error {
		trail, err := loadRestoredCheckpointTrail(ctx, store, installation, options, key)
		if err != nil {
			if errors.Is(err, local.ErrCheckpointCredential) || errors.Is(err, recovery.ErrCheckpoint) {
				return errors.Join(err, service.Replay(ctx, installation, recovery.Head{}, nil, nil))
			}
			return err
		}
		return service.Replay(ctx, installation, trail.Head, trail.Entries, key)
	})
}

func loadRestoredCheckpointTrail(ctx context.Context, store *postgres.Store, installation work.ID,
	options restoreReplayOptions, key ed25519.PublicKey,
) (recovery.Trail, error) {
	location, err := store.ReadCheckpointLocation(ctx, installation)
	if err != nil {
		return recovery.Trail{}, err
	}
	start, err := checkpointDestinationID(location.Endpoint, location.Bucket)
	if err != nil {
		return recovery.Trail{}, recovery.ErrCheckpoint
	}
	base, err := store.ReadCheckpointHead(ctx, installation)
	if err != nil {
		return recovery.Trail{}, err
	}
	uid, err := checkpointWorkerUID()
	if err != nil {
		return recovery.Trail{}, err
	}
	command := checkpointLocal{Store: store, Installation: installation, Path: local.CheckpointPath, WorkerUID: uid, Egress: egress.New()}
	catalog, err := readCheckpointCatalog(options.destinations, installation)
	if err != nil {
		return recovery.Trail{}, err
	}
	lookup, close := command.lookupCheckpointReplica(location, start, catalog)
	defer close()
	readBackup := func(ctx context.Context, after uint64) (recovery.CheckpointBatch, error) {
		return store.ReadCheckpointBatch(ctx, installation, after)
	}
	trail, err := recovery.FollowHandovers(ctx, lookup, start, options.fallback, installation, base, key, readBackup)
	if err != nil || trail.Head == (recovery.Head{}) || (options.expectedSet && trail.Head != options.head) {
		return recovery.Trail{}, errors.Join(recovery.ErrCheckpoint, err)
	}
	if err := command.registerCheckpointTrail(ctx, trail, location, start, catalog, options.backupFile); err != nil {
		return recovery.Trail{}, err
	}
	return trail, nil
}

func readCheckpointCatalog(path string, installation work.ID) (map[work.Digest]checkpointCredentialFile, error) {
	catalog := make(map[work.Digest]checkpointCredentialFile)
	if path == "" {
		return catalog, nil
	}
	raw, err := readSecretKeyFile(path, 0, protectedFileLimit)
	if err != nil {
		return nil, local.ErrCheckpointCredential
	}
	defer clear(raw)
	var rows []checkpointCredentialFile
	if json.Unmarshal(raw, &rows) != nil {
		return nil, local.ErrCheckpointCredential
	}
	for _, item := range rows {
		digest, err := checkpointDestinationID(item.Endpoint, item.Bucket)
		if err != nil || item.Installation != installation || item.Organization == (work.ID{}) || item.SecretKey == "" {
			return nil, local.ErrCheckpointCredential
		}
		if _, exists := catalog[digest]; exists {
			return nil, local.ErrCheckpointCredential
		}
		catalog[digest] = item
	}
	return catalog, nil
}

func (r checkpointLocal) lookupCheckpointReplica(location recovery.CheckpointLocation, start work.Digest,
	catalog map[work.Digest]checkpointCredentialFile,
) (recovery.HandoverLookup, func()) {
	var closeHandles []func()
	opened := make(map[work.Digest]recovery.HandoverReplica)
	lookup := func(target work.Digest) (recovery.HandoverReplica, error) {
		if remote, ok := opened[target]; ok {
			return remote, nil
		}
		remote, closeHandle, err := r.openCatalogEndpoint(target, start, location, catalog)
		if err != nil {
			return nil, err
		}
		closeHandles = append(closeHandles, closeHandle)
		opened[target] = remote
		return remote, nil
	}
	return lookup, func() {
		for _, closeHandle := range closeHandles {
			closeHandle()
		}
	}
}

func (r checkpointLocal) openCatalogEndpoint(target, start work.Digest, location recovery.CheckpointLocation,
	catalog map[work.Digest]checkpointCredentialFile,
) (recovery.HandoverReplica, func(), error) {
	if configuration, ok := catalog[target]; ok {
		return openCheckpointRemote(r.Egress, configuration)
	}
	if target == start {
		return checkpointRemoteFromFile(r.Path, r.WorkerUID, r.Installation, r.Egress, location)
	}
	return nil, nil, local.ErrCheckpointCredential
}

func (r checkpointLocal) registerCheckpointTrail(ctx context.Context, trail recovery.Trail, current recovery.CheckpointLocation,
	start work.Digest, catalog map[work.Digest]checkpointCredentialFile, backupFile string,
) error {
	credential, provided := catalog[trail.Final]
	if !provided {
		if trail.Final == start {
			return nil
		}
		return local.ErrCheckpointCredential
	}
	if current.CredentialGeneration >= math.MaxInt64 {
		return local.ErrCheckpointCredential
	}
	return r.installTrailCredential(ctx, current, credential, backupFile)
}

func (r checkpointLocal) installTrailCredential(ctx context.Context, current recovery.CheckpointLocation, credential checkpointCredentialFile, backupFile string) error {
	if backupFile == "" {
		backupFile = os.Getenv("CODENAME_BACKUP_CREDENTIAL_FILE")
	}
	remote, closeRemote, err := openCheckpointRemote(r.Egress, credential)
	if err != nil {
		return err
	}
	defer closeRemote()
	if err := r.ensureCheckpointSeparate(remote, backupFile); err != nil {
		return err
	}
	if err := remote.VerifyCheckpointWrites(ctx); err != nil {
		return err
	}
	if err := local.PrepareCheckpointDirectory(r.Path); err != nil {
		return err
	}
	if err := local.RemoveUncommittedCheckpointCredentials(r.Path, current.CredentialGeneration); err != nil {
		return err
	}
	raw, err := json.Marshal(credential)
	if err != nil {
		return err
	}
	defer clear(raw)
	location := recovery.CheckpointLocation{Organization: credential.Organization, Endpoint: credential.Endpoint,
		Bucket: credential.Bucket, CredentialGeneration: current.CredentialGeneration + 1}
	return r.installCheckpointCredential(ctx, location, current.CredentialGeneration, credential, raw)
}
