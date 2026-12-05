package bootstrap

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type SignerConfig struct {
	SeedPath   string
	Socket     cpipc.Endpoint
	key        signer.SigningKey
	connectors cpipc.ConnectorSigning
	quarantine ports.IdentityQuarantineChecker
}

func StartSigner(ctx context.Context, config SignerConfig, evidence signer.WorkStore) (*cpipc.Server, error) {
	if evidence == nil {
		return nil, errors.New("signer requires independent approval evidence")
	}
	if err := config.Socket.Validate(); err != nil {
		return nil, err
	}
	key := config.key
	if key == nil {
		var err error
		key, err = readSigningKey(config.SeedPath)
		if err != nil {
			return nil, err
		}
	}
	approval, err := newApprovedSigner(evidence, key)
	if err != nil {
		return nil, err
	}
	return cpipc.StartWorkSigner(ctx, config.Socket, approval.SignApprovedStep, nil, config.connectors, config.quarantine)
}

type approvedSigner struct{ service *signer.Service }

func newApprovedSigner(evidence signer.WorkStore, key signer.SigningKey) (approvedSigner, error) {
	service, err := signer.New(evidence, key, clock.Real{})
	return approvedSigner{service: service}, err
}

func (s approvedSigner) SignApprovedStep(ctx context.Context, ref ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	result, err := s.service.SignApprovedStep(ctx, ref)
	if errors.Is(err, trust.ErrDenied) || errors.Is(err, errcode.RUN002) {
		return ports.SignedEnvelope{}, cpipc.ErrDenied
	}
	return result, err
}

var errSignerKey = errors.New("signing key requires a signer-owned regular seed file with mode 0400 or 0600")

func readSigningKey(path string) (signer.SigningKey, error) {
	seed, err := readOwnedSeed(path)
	if err != nil {
		return nil, err
	}
	defer clear(seed[:])
	return signing.NewEd25519(seed[:])
}

func readOwnedSeed(path string) ([ed25519.SeedSize]byte, error) {
	if os.Geteuid() <= 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return [ed25519.SeedSize]byte{}, errSignerKey
	}
	dir, err := openSigningDirectory(filepath.Dir(path))
	if err != nil {
		return [ed25519.SeedSize]byte{}, errSignerKey
	}
	defer func() { _ = dir.Close() }()
	file, info, err := validate.OpenRegular(dir, filepath.Base(path))
	if err != nil {
		return [ed25519.SeedSize]byte{}, errSignerKey
	}
	defer func() { _ = file.Close() }()
	if (info.Mode() != 0o400 && info.Mode() != 0o600) || info.Size() != ed25519.SeedSize {
		return [ed25519.SeedSize]byte{}, errSignerKey
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int64(owner.Uid) != int64(os.Geteuid()) || owner.Nlink != 1 {
		return [ed25519.SeedSize]byte{}, errSignerKey
	}
	var seed [ed25519.SeedSize + 1]byte
	defer clear(seed[:])
	n, err := io.ReadFull(file, seed[:])
	if n != ed25519.SeedSize || !errors.Is(err, io.ErrUnexpectedEOF) {
		return [ed25519.SeedSize]byte{}, errSignerKey
	}
	return [ed25519.SeedSize]byte(seed[:ed25519.SeedSize]), nil
}

func openSigningDirectory(path string) (*os.Root, error) {
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	relative := strings.TrimPrefix(path, "/")
	if relative == "" {
		relative = "."
	}
	for component, rest, more := strings.Cut(relative, "/"); ; component, rest, more = strings.Cut(rest, "/") {
		next, err := openSigningSubdirectory(root, component, more)
		_ = root.Close()
		if err != nil {
			return nil, err
		}
		if !more {
			return next, nil
		}
		root = next
	}
}

func openSigningSubdirectory(root *os.Root, name string, ancestor bool) (*os.Root, error) {
	before, err := root.Lstat(name)
	if err != nil || !before.IsDir() {
		return nil, errSignerKey
	}
	dir, err := root.OpenRoot(name)
	if err != nil {
		return nil, errSignerKey
	}
	info, err := dir.Stat(".")
	if err != nil || !os.SameFile(before, info) || !validate.OwnedByRootOrUser(info) ||
		(info.Mode().Perm()&0o022 != 0 && (!ancestor || info.Mode()&os.ModeSticky == 0)) {
		_ = dir.Close()
		return nil, errSignerKey
	}
	return dir, nil
}
