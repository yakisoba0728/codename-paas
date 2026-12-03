//go:build linux

package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// Lock serializes all state changes in a private, persistent host directory.
func Lock(directory string) (func(), error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, ErrPolicy
	}
	if err := os.Mkdir(directory, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !validate.OwnedByRootOrUser(info) {
		return nil, ErrPolicy
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	lock, err := root.OpenFile("lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return func() { _ = lock.Close() }, nil
}

type metadataStore string

func (s metadataStore) filename(role string) string {
	sum := sha256.Sum256([]byte(role))
	return filepath.Join(string(s), hex.EncodeToString(sum[:])+".json")
}

func (s metadataStore) Load(_ context.Context, role string) ([]byte, error) {
	root, err := os.OpenRoot(string(s))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(filepath.Base(s.filename(role)))
}

func (s metadataStore) Persist(_ context.Context, role string, data []byte) error {
	if err := checkMetadata(role, data); err != nil {
		return err
	}
	return WriteFile(s.filename(role), data, 0600)
}

func checkMetadata(role string, data []byte) error {
	switch role {
	case metadata.ROOT:
		root, err := metadata.Root().FromBytes(data)
		if err != nil {
			return err
		}
		return separateRoles(root.Signed)
	case metadata.TIMESTAMP:
		timestamp, err := metadata.Timestamp().FromBytes(data)
		if err != nil {
			return err
		}
		return requireLink(timestamp.Signed.Meta["snapshot.json"])
	case metadata.SNAPSHOT:
		snapshot, err := metadata.Snapshot().FromBytes(data)
		if err != nil {
			return err
		}
		return requireLink(snapshot.Signed.Meta["targets.json"])
	default:
		return nil
	}
}

func requireLink(link *metadata.MetaFiles) error {
	if link == nil || link.Length <= 0 || len(link.Hashes["sha256"]) != sha256.Size {
		return ErrPolicy
	}
	return nil
}

func separateRoles(root metadata.RootType) error {
	assigned := make(map[string]string)
	for _, name := range []string{metadata.ROOT, metadata.TARGETS, metadata.SNAPSHOT, metadata.TIMESTAMP} {
		role, ok := root.Roles[name]
		if !ok || role == nil || role.Threshold < 1 || role.Threshold > len(role.KeyIDs) {
			return ErrPolicy
		}
		for _, id := range role.KeyIDs {
			key := root.Keys[id]
			if key == nil || key.Value.PublicKey == "" || assigned[key.Value.PublicKey] != "" {
				return ErrPolicy
			}
			assigned[key.Value.PublicKey] = name
		}
	}
	return nil
}

// WriteFile atomically replaces a file and makes the rename durable.
func WriteFile(name string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(name)
	file, err := os.CreateTemp(dir, ".update-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }()
	if err := writeAndSync(file, data, mode); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), name); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	parent, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(parent.Sync(), parent.Close())
}

func writeAndSync(file *os.File, data []byte, mode os.FileMode) (err error) {
	defer func() { err = errors.Join(err, file.Close()) }()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		return err
	}
	return file.Sync()
}

func verifiedTargets(ctx context.Context, store metadataStore) ([]byte, time.Time, error) {
	root, err := readMetadata(ctx, store, metadata.ROOT, metadata.Root())
	if err != nil {
		return nil, time.Time{}, err
	}
	timestamp, err := readMetadata(ctx, store, metadata.TIMESTAMP, metadata.Timestamp())
	if err != nil {
		return nil, time.Time{}, err
	}
	rawSnapshot, err := store.Load(ctx, metadata.SNAPSHOT)
	if err != nil {
		return nil, time.Time{}, err
	}
	if err := verifyLink(timestamp.Signed.Meta["snapshot.json"], rawSnapshot); err != nil {
		return nil, time.Time{}, err
	}
	snapshot, err := metadata.Snapshot().FromBytes(rawSnapshot)
	if err != nil {
		return nil, time.Time{}, err
	}
	raw, err := store.Load(ctx, metadata.TARGETS)
	if err != nil {
		return nil, time.Time{}, err
	}
	if err := verifyLink(snapshot.Signed.Meta["targets.json"], raw); err != nil {
		return nil, time.Time{}, err
	}
	targets, err := metadata.Targets().FromBytes(raw)
	if err != nil {
		return nil, time.Time{}, err
	}
	return raw, earliest(root.Signed.Expires, timestamp.Signed.Expires, snapshot.Signed.Expires, targets.Signed.Expires), nil
}

func earliest(first time.Time, others ...time.Time) time.Time {
	for _, value := range others {
		if value.Before(first) {
			first = value
		}
	}
	return first
}

func readMetadata[T metadata.Roles](ctx context.Context, store metadataStore, role string, doc *metadata.Metadata[T]) (*metadata.Metadata[T], error) {
	raw, err := store.Load(ctx, role)
	if err != nil {
		return nil, err
	}
	return doc.FromBytes(raw)
}

func verifyLink(link *metadata.MetaFiles, raw []byte) error {
	if err := requireLink(link); err != nil {
		return err
	}
	return link.VerifyLengthHashes(raw)
}

type releaseFloor struct {
	Release Release           `json:"release"`
	Digest  [sha256.Size]byte `json:"sha256"`
}

func (s metadataStore) acceptRelease(observed releaseFloor) error {
	name := filepath.Join(string(s), "release-floor.json")
	previous, err := ReadFile(name, 4096)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		var floor releaseFloor
		if json.Unmarshal(previous, &floor) != nil || !observed.follows(floor) {
			return ErrPolicy
		}
	}
	raw, err := json.Marshal(observed)
	if err != nil {
		return err
	}
	return WriteFile(name, raw, 0600)
}

func (candidate releaseFloor) follows(previous releaseFloor) bool {
	next, floor := candidate.Release, previous.Release
	if floor.Component != next.Component || floor.Channel != next.Channel ||
		CompareVersion(next.Version, floor.Version) < 0 || CompareVersion(next.MinSafeVersion, floor.MinSafeVersion) < 0 {
		return false
	}
	return next.Version != floor.Version || (candidate.Digest == previous.Digest &&
		next.PublishedAt.Equal(floor.PublishedAt) && next.ObservedSince.Equal(floor.ObservedSince))
}

func (s metadataStore) bind(cfg Config) error {
	name := filepath.Join(string(s), "repository-binding.json")
	expected, err := json.Marshal([]string{cfg.Repository, cfg.RootSHA256, cfg.Channel, cfg.Component})
	if err != nil {
		return err
	}
	old, err := ReadFile(name, 16<<10)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return WriteFile(name, expected, 0600)
	case err != nil:
		return err
	case string(expected) != string(old):
		return ErrPolicy
	default:
		return nil
	}
}
