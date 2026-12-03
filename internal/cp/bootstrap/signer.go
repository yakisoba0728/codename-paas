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
	"github.com/codename-dev/codename/internal/platform/validate"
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
	service, err := signer.New(evidence, key, clock.Real{})
	if err != nil {
		return nil, err
	}
	return cpipc.StartSigner(ctx, config.Socket, approvedSigner{service}.SignApprovedStep)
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
	if os.Geteuid() <= 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errSignerKey
	}
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, errSignerKey
	}
	defer func() { _ = dir.Close() }()
	file, info, err := validate.OpenRegular(dir, filepath.Base(path), os.O_RDONLY|syscall.O_NONBLOCK)
	if err != nil {
		return nil, errSignerKey
	}
	defer func() { _ = file.Close() }()
	if (info.Mode() != 0o400 && info.Mode() != 0o600) || info.Size() != ed25519.SeedSize {
		return nil, errSignerKey
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int64(owner.Uid) != int64(os.Geteuid()) || owner.Nlink != 1 {
		return nil, errSignerKey
	}
	var seed [ed25519.SeedSize + 1]byte
	defer clear(seed[:])
	n, err := io.ReadFull(file, seed[:])
	if n != ed25519.SeedSize || !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, errSignerKey
	}
	return signing.NewEd25519(seed[:ed25519.SeedSize])
}
