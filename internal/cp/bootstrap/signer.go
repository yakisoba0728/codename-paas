package bootstrap

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type SignerConfig struct {
	SeedPath string
	Socket   cpipc.Endpoint
}

func StartSigner(ctx context.Context, config SignerConfig, evidence signer.WorkStore) (*cpipc.Server, error) {
	if evidence == nil {
		return nil, errors.New("signer requires independent approval evidence")
	}
	if err := config.Socket.Validate(); err != nil {
		return nil, err
	}
	key, err := readSigningKey(config.SeedPath)
	if err != nil {
		return nil, err
	}
	return startWorkSigner(ctx, config.Socket, evidence, key)
}

func startWorkSigner(ctx context.Context, endpoint cpipc.Endpoint, evidence signer.WorkStore, key signer.SigningKey) (*cpipc.Server, error) {
	service, err := signer.New(evidence, key, clock.Real{})
	if err != nil {
		return nil, err
	}
	return cpipc.StartSigner(ctx, endpoint, approvedSigner{service}.SignApprovedStep)
}

type approvedSigner struct{ service *signer.Service }

func (s approvedSigner) SignApprovedStep(ctx context.Context, ref ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	result, err := s.service.SignApprovedStep(ctx, ref)
	if errors.Is(err, trust.ErrDenied) {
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
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return [ed25519.SeedSize]byte{}, errSignerKey
	}
	defer func() { _ = dir.Close() }()
	file, err := dir.OpenFile(filepath.Base(path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return [ed25519.SeedSize]byte{}, errSignerKey
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || (info.Mode() != 0o400 && info.Mode() != 0o600) || info.Size() != ed25519.SeedSize {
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
