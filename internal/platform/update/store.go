//go:build linux

package update

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// Lock serializes all state changes in a private, persistent host directory.
const (
	readStateFileFlags   = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	createStateFileFlags = os.O_WRONLY | os.O_CREATE | os.O_EXCL | syscall.O_NOFOLLOW
)

func Lock(directory string) (func(), error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, ErrPolicy
	}
	if err := os.Mkdir(directory, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !execargv.TrustedDirectory(directory) {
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

// Load reads at most the largest metadata length that go-tuf accepts (targets).
func (s metadataStore) Load(_ context.Context, role string) ([]byte, error) {
	return ReadFile(s.filename(role), 5_000_000)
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

// D-058 (amended 2026-12-07 by user decision): root keys live on two offline
// devices, one signature meets the quorum and the other device is the spare.
// A root needs at least two keys and a quorum of at least one but below its
// key count, so losing one device never stops rotation. A rotation outside
// this floor is rejected even when validly signed. The compromise of one key
// is recovered only by manual reinstallation.
const (
	minRootThreshold = 1
	minRootKeys      = 2
)

// separateRoles gives each key one role. Keys compare by their public key
// bytes, as in go-tuf's VerifyDelegate, so encoding aliases count once.
func separateRoles(root metadata.RootType) error {
	assigned := make(map[string]bool)
	for _, name := range []string{metadata.ROOT, metadata.TARGETS, metadata.SNAPSHOT, metadata.TIMESTAMP} {
		role, ok := root.Roles[name]
		if !ok || role == nil || role.Threshold < 1 || role.Threshold > len(role.KeyIDs) {
			return ErrPolicy
		}
		for _, id := range role.KeyIDs {
			material, err := fingerprint(root.Keys[id])
			if err != nil || assigned[material] {
				return ErrPolicy
			}
			assigned[material] = true
		}
	}
	// Key IDs count distinct key material here: the loop above already
	// rejected two IDs for one public key, even inside one role.
	if role := root.Roles[metadata.ROOT]; role.Threshold < minRootThreshold || len(role.KeyIDs) < minRootKeys || role.Threshold >= len(role.KeyIDs) {
		return ErrPolicy
	}
	return nil
}

func fingerprint(key *metadata.Key) (string, error) {
	if key == nil {
		return "", ErrPolicy
	}
	public, err := key.ToPublicKey()
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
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

const (
	floorFile   = "release-floor.json"
	bindingFile = "repository-binding.json"
)

// releaseFloor is the last latest release that passed TUF and keyless
// verification, with the root version and the targets keys that signed it.
type releaseFloor struct {
	Release Release           `json:"release"`
	Digest  [sha256.Size]byte `json:"sha256"`
	Root    int64             `json:"root"`
	Signers []string          `json:"signers"`
}

// observe records which targets keys of the trusted root actually signed the
// current targets metadata. Listed but unverified signatures do not count.
func observe(root *metadata.Metadata[metadata.RootType], targets *metadata.Metadata[metadata.TargetsType],
	latest Release, digest [sha256.Size]byte) (releaseFloor, error) {
	observed := releaseFloor{Release: latest, Digest: digest, Root: root.Signed.Version}
	for _, id := range root.Signed.Roles[metadata.TARGETS].KeyIDs {
		single := *root
		single.Signed.Roles = map[string]*metadata.Role{metadata.TARGETS: {KeyIDs: []string{id}, Threshold: 1}}
		if single.VerifyDelegate(metadata.TARGETS, targets) != nil {
			continue
		}
		material, err := fingerprint(root.Signed.Keys[id])
		if err != nil {
			return releaseFloor{}, err
		}
		observed.Signers = append(observed.Signers, material)
	}
	return observed, nil
}

// floor returns the stored floor while its signers still meet the targets
// threshold of the trusted root. A rotation that revokes them (D-058 key
// recovery) drops the floor with a notice, and the next verified release
// sets it again.
func (s metadataStore) floor(root metadata.RootType, notice io.Writer) (*releaseFloor, error) {
	raw, err := ReadFile(filepath.Join(string(s), floorFile), 16<<10)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var floor releaseFloor
	if err := json.Unmarshal(raw, &floor); err != nil {
		return nil, ErrPolicy
	}
	if !floor.trustedBy(root) {
		_, _ = fmt.Fprintf(notice, "release floor %s dropped: root version %d no longer trusts the targets keys that signed it\n",
			floor.Release.Version, root.Version)
		return nil, s.remove(floorFile)
	}
	return &floor, nil
}

func (f releaseFloor) trustedBy(root metadata.RootType) bool {
	role := root.Roles[metadata.TARGETS]
	current := make(map[string]bool, len(role.KeyIDs))
	for _, id := range role.KeyIDs {
		if material, err := fingerprint(root.Keys[id]); err == nil {
			current[material] = true
		}
	}
	signed := 0
	for _, signer := range f.Signers {
		if current[signer] {
			signed++
			delete(current, signer)
		}
	}
	return signed >= role.Threshold
}

func (s metadataStore) acceptRelease(verified releaseFloor) error {
	raw, err := json.Marshal(verified)
	if err != nil {
		return err
	}
	return WriteFile(filepath.Join(string(s), floorFile), raw, 0600)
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

// ResetFloor forgets the last verified release and says so on notice. The
// caller holds Lock.
func ResetFloor(stateDir string, notice io.Writer) error {
	if err := metadataStore(stateDir).remove(floorFile); err != nil {
		return err
	}
	_, err := fmt.Fprintln(notice, "release floor reset by root; the next verified release sets it again")
	return err
}

func (s metadataStore) remove(name string) error {
	return RemoveFile(filepath.Join(string(s), name))
}

// bind ties the cache to one root anchor, channel and component. When one of
// them changes (for example a D-058 reinstall with a new root), cached
// metadata and the floor are discarded with a notice, not reused. A new
// repository URL alone keeps the trusted root and the floor (R6DRO-008).
func (s metadataStore) bind(cfg Config, notice io.Writer) error {
	expected, err := json.Marshal([]string{cfg.RootSHA256, cfg.Channel, cfg.Component})
	if err != nil {
		return err
	}
	old, err := ReadFile(filepath.Join(string(s), bindingFile), 16<<10)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	case string(expected) == string(old):
		return nil
	default:
		_, _ = fmt.Fprintln(notice, "release cache rebound: the root anchor, channel or component changed, so cached metadata and the release floor were discarded")
	}
	for _, role := range []string{metadata.ROOT, metadata.TIMESTAMP, metadata.SNAPSHOT, metadata.TARGETS} {
		if err := s.remove(filepath.Base(s.filename(role))); err != nil {
			return err
		}
	}
	if err := s.remove(floorFile); err != nil {
		return err
	}
	return WriteFile(filepath.Join(string(s), bindingFile), expected, 0600)
}
