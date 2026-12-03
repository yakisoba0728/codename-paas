//go:build linux

// Package update verifies release artifacts at the local host trust boundary.
package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"time"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
	"golang.org/x/mod/semver"
)

const (
	Server          = "codename-server"
	Agent           = "codename-agent"
	maxArtifact     = 256 << 20
	maxBundle       = 1 << 20
	maxRecallReason = 200
)

var (
	ErrPolicy = errors.New("release update policy rejected the candidate")
	// ErrRegressed is a signed latest release behind the last verified one.
	ErrRegressed = fmt.Errorf("%w: the signed latest release regressed", ErrPolicy)
	// ErrUnavailable marks repository transport failures, not verification results.
	ErrUnavailable = errors.New("release repository is unavailable")
	// ErrRecalled marks a signed release that its publisher recalled.
	ErrRecalled = fmt.Errorf("%w: the release was recalled", ErrPolicy)
)

type Fetch func(context.Context, string, int64) (int, []byte, error)

// Config comes from the local installation. Each component has its own StateDir.
type Config struct {
	Repository string        `json:"repository"`
	RootFile   string        `json:"rootFile"`
	RootSHA256 string        `json:"rootSHA256"`
	Channel    string        `json:"channel"`
	StateDir   string        `json:"-"`
	Component  string        `json:"-"`
	Keyless    KeylessPolicy `json:"keyless"`
}

type Repository struct {
	policy    Config
	transport Fetch
	signature SignatureVerifier
	// notice receives the root diagnostics for a dropped floor or a
	// discarded cache (R6DRO-008).
	notice io.Writer
}

func NewRepository(policy Config, transport Fetch, notice io.Writer) (Repository, error) {
	signature, err := policy.Keyless.verifier()
	if err != nil {
		return Repository{}, err
	}
	return Repository{policy: policy, transport: transport, signature: signature, notice: notice}, nil
}

type Release struct {
	Version         string    `json:"version"`
	MinSafeVersion  string    `json:"minSafeVersion"`
	Channel         string    `json:"channel"`
	Component       string    `json:"component"`
	OS              string    `json:"os"`
	Arch            string    `json:"arch"`
	PublishedAt     time.Time `json:"publishedAt"`
	ObservedSince   time.Time `json:"observedSince"`
	CompatibleUntil time.Time `json:"compatibleUntil"`
	// A recall is published as newly signed targets; the entry and latest stay.
	Recalled     bool   `json:"recalled,omitempty"`
	RecallReason string `json:"recallReason,omitempty"`
}

// Recall reports a recalled release with its signed reason. Updaters and the
// installer never choose it as a new target; an installed copy stays (D-036).
func (r Release) Recall() error {
	if !r.Recalled {
		return nil
	}
	return fmt.Errorf("%w: %s %q", ErrRecalled, r.Version, r.RecallReason)
}

type Pin struct {
	Version       string
	BinarySHA256  []byte
	TargetsSHA256 []byte
}

type View struct {
	update        *updater.Updater
	repo          Repository
	store         metadataStore
	top           map[string]*metadata.TargetFiles
	prefix        string
	targetsSHA256 [sha256.Size]byte
	latest        Release
	expiresAt     time.Time
	observed      releaseFloor
	floor         *releaseFloor
}

// Open refreshes TUF using the persistent local cache. The caller holds Lock.
func (r Repository) Open(ctx context.Context) (*View, error) {
	root, err := r.policy.anchor()
	if err != nil || r.transport == nil || r.signature == nil {
		return nil, errors.Join(ErrPolicy, err)
	}
	metadataURL, err := url.JoinPath(r.policy.Repository, "metadata")
	if err != nil {
		return nil, err
	}
	cfg, err := config.New(metadataURL, root)
	if err != nil {
		return nil, err
	}
	cfg.RemoteTargetsURL, err = url.JoinPath(r.policy.Repository, "targets")
	if err != nil {
		return nil, err
	}
	store := metadataStore(r.policy.StateDir)
	if err := store.bind(r.policy, r.notice); err != nil {
		return nil, err
	}
	cfg.MetadataStore = store
	cfg.Fetcher = releaseFetcher{r.transport}
	client, err := updater.NewContext(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return r.refresh(ctx, client, store)
}

func (r Repository) refresh(ctx context.Context, client *updater.Updater, store metadataStore) (*View, error) {
	if err := client.RefreshContext(ctx); err != nil {
		return nil, err
	}
	raw, expiresAt, err := verifiedTargets(ctx, store)
	if err != nil {
		return nil, err
	}
	v := &View{
		update: client, repo: r, store: store, top: client.GetTopLevelTargets(),
		prefix:        path.Join(r.policy.Channel, runtime.GOOS, runtime.GOARCH, r.policy.Component),
		targetsSHA256: sha256.Sum256(raw), expiresAt: expiresAt,
	}
	v.latest, _, err = v.target(path.Join(v.prefix, "latest"))
	if err != nil {
		return nil, err
	}
	digest, err := v.Digest(v.latest.Version)
	if err != nil {
		return nil, err
	}
	trusted := client.GetTrustedMetadataSet()
	if v.observed, err = observe(trusted.Root, trusted.Targets[metadata.TARGETS], v.latest, digest); err != nil {
		return nil, err
	}
	v.floor, err = store.floor(trusted.Root.Signed, r.notice)
	return v, err
}

// Regression reports a signed latest release behind the last fully verified
// one. It stops new application but not checks or reverts (06 §9.4).
func (v *View) Regression() error {
	if v.floor == nil || v.observed.follows(*v.floor) {
		return nil
	}
	return fmt.Errorf("%w: verified %s, signed latest %s", ErrRegressed, v.floor.Release.Version, v.latest.Version)
}

func (c Config) anchor() ([]byte, error) {
	if !filepath.IsAbs(c.RootFile) || (c.Component != Server && c.Component != Agent) ||
		(c.Channel != "stable" && c.Channel != "beta" && c.Channel != "nightly") {
		return nil, ErrPolicy
	}
	data, err := ReadFile(c.RootFile, 512000)
	digest := sha256.Sum256(data)
	if err != nil || hex.EncodeToString(digest[:]) != c.RootSHA256 {
		return nil, ErrPolicy
	}
	return data, checkMetadata(metadata.ROOT, data)
}

func (v *View) Latest() Release { return v.latest }

func (v *View) ExpiresAt() time.Time { return v.expiresAt }

func (v *View) CanRevert() bool {
	now := time.Now()
	return now.Before(v.expiresAt) && now.Before(v.latest.CompatibleUntil)
}

func ValidVersion(version string) bool {
	return len(version) <= 100 && semver.IsValid(version) && semver.Canonical(version) == version
}

func CompareVersion(a, b string) int { return semver.Compare(a, b) }

func (v *View) target(name string) (Release, *metadata.TargetFiles, error) {
	target := v.top[name]
	if !boundedTarget(target, maxArtifact) || target.Custom == nil {
		return Release{}, nil, ErrPolicy
	}
	var release Release
	if err := json.Unmarshal(*target.Custom, &release); err != nil || !v.validRelease(release) {
		return Release{}, nil, ErrPolicy
	}
	return release, target, nil
}

func (v *View) validRelease(r Release) bool {
	c := v.repo.policy
	return ValidVersion(r.Version) && ValidVersion(r.MinSafeVersion) && CompareVersion(r.Version, r.MinSafeVersion) >= 0 &&
		r.Channel == c.Channel && r.Component == c.Component && r.OS == runtime.GOOS && r.Arch == runtime.GOARCH &&
		!r.PublishedAt.IsZero() && !r.ObservedSince.IsZero() && r.PublishedAt.Sub(r.ObservedSince) >= 48*time.Hour &&
		!r.PublishedAt.After(time.Now()) && r.CompatibleUntil.After(r.PublishedAt) &&
		(r.Recalled || r.RecallReason == "") && utf8.RuneCountInString(r.RecallReason) <= maxRecallReason &&
		validate.Text(r.RecallReason, utf8.UTFMax*maxRecallReason) == nil
}

func boundedTarget(target *metadata.TargetFiles, limit int64) bool {
	return target != nil && target.Length > 0 && target.Length <= limit && len(target.Hashes["sha256"]) == sha256.Size
}

// Digest returns the current signed digest of a version still eligible for installation.
func (v *View) Digest(version string) ([sha256.Size]byte, error) {
	target, err := v.versionTarget(version)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return [sha256.Size]byte(target.Hashes["sha256"]), nil
}

func (v *View) versionTarget(version string) (*metadata.TargetFiles, error) {
	if !time.Now().Before(v.expiresAt) || !ValidVersion(version) || CompareVersion(version, v.latest.MinSafeVersion) < 0 ||
		CompareVersion(version, v.latest.Version) > 0 {
		return nil, ErrPolicy
	}
	// A regressed repository cannot lower the minimum safe version below the
	// last fully verified release's, for reverts included (R6DRO-009, A37).
	if v.floor != nil && CompareVersion(version, v.floor.Release.MinSafeVersion) < 0 {
		return nil, fmt.Errorf("%w: %s is below the minimum safe version %s of verified %s",
			ErrRegressed, version, v.floor.Release.MinSafeVersion, v.floor.Release.Version)
	}
	release, target, err := v.target(path.Join(v.prefix, version))
	if err != nil || release.Version != version {
		return nil, ErrPolicy
	}
	if version == v.latest.Version {
		latest := v.top[path.Join(v.prefix, "latest")]
		if !bytes.Equal(latest.Hashes["sha256"], target.Hashes["sha256"]) || release != v.latest {
			return nil, ErrPolicy
		}
	}
	return target, nil
}

// Download verifies both offline TUF authority and CI keyless signing before
// returning executable bytes. An agent-signed work request also pins both digests.
func (v *View) Download(ctx context.Context, version string, pin *Pin) ([]byte, error) {
	latest := version == v.latest.Version
	if latest {
		if err := v.Regression(); err != nil {
			return nil, err
		}
	}
	digest, err := v.Digest(version)
	if err != nil {
		return nil, err
	}
	if pin != nil && (pin.Version != version || !equalDigest(pin.BinarySHA256, digest) ||
		!equalDigest(pin.TargetsSHA256, v.targetsSHA256)) {
		return nil, ErrPolicy
	}
	name := path.Join(v.prefix, version)
	bundle := v.top[name+".sigstore.json"]
	if !boundedTarget(bundle, maxBundle) {
		return nil, ErrPolicy
	}
	artifact, err := v.download(ctx, v.top[name], bundle)
	if err == nil && latest {
		// Only a release that passed both TUF and keyless verification moves the floor.
		err = v.store.acceptRelease(v.observed)
	}
	if err != nil {
		return nil, err
	}
	return artifact, nil
}

func equalDigest(raw []byte, expected [sha256.Size]byte) bool {
	return len(raw) == sha256.Size && [sha256.Size]byte(raw) == expected
}

func (v *View) download(ctx context.Context, target, bundle *metadata.TargetFiles) ([]byte, error) {
	dir, err := os.MkdirTemp(v.repo.policy.StateDir, "verify-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	binaryPath, bundlePath := filepath.Join(dir, "binary"), filepath.Join(dir, "bundle.json")
	_, artifact, err := v.update.DownloadTargetContext(ctx, target, binaryPath, "")
	if err != nil {
		return nil, err
	}
	if _, _, err := v.update.DownloadTargetContext(ctx, bundle, bundlePath, ""); err != nil {
		return nil, err
	}
	if err := v.repo.signature(ctx, binaryPath, bundlePath); err != nil {
		return nil, err
	}
	return artifact, nil
}

type releaseFetcher struct {
	fetch Fetch
}

func (f releaseFetcher) DownloadFile(string, int64, time.Duration) ([]byte, error) {
	return nil, ErrPolicy
}

func (f releaseFetcher) DownloadFileContext(ctx context.Context, raw string, limit int64) ([]byte, error) {
	status, payload, err := f.fetch(ctx, raw, limit)
	if err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	if status != 200 {
		return nil, &metadata.ErrDownloadHTTP{StatusCode: status, URL: raw}
	}
	if int64(len(payload)) > limit {
		return nil, ErrPolicy
	}
	return payload, nil
}

// Unavailable reports a failure to reach the repository rather than a
// verification result.
func Unavailable(err error) bool {
	var status *metadata.ErrDownloadHTTP
	return errors.Is(err, ErrUnavailable) || errors.As(err, &status)
}
