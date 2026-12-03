//go:build linux

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type RecoveryNodeSigner struct {
	Store        *postgres.Store
	Installation work.ID
	Authority    *pki.Authority
	PublicKey    ed25519.PublicKey
}

func (s RecoveryNodeSigner) Issue(ctx context.Context, request ports.RecoveryNodeRequest) (ports.Certificate, error) {
	if s.Store == nil || s.Authority == nil || request.Installation != s.Installation {
		return ports.Certificate{}, cpipc.ErrConfig
	}
	cert, err := s.Store.IssueRecoveryNode(ctx, request, s.PublicKey, func(identity postgres.RecoveryNodeIdentity) (ports.Certificate, error) {
		now := time.Now().UTC()
		cert, _, err := s.Authority.Issue(identity.Peer, identity.Enrollment, identity.Generation, identity.PublicKey, now, now.Add(24*time.Hour))
		return cert, err
	})
	if errors.Is(err, recovery.ErrRestore) {
		return ports.Certificate{}, errors.Join(cpipc.ErrDenied, err)
	}
	return cert, err
}

func configuredRecoveryNodeSigner(installation work.ID, store *postgres.Store) (RecoveryNodeSigner, error) {
	var result RecoveryNodeSigner
	uid := os.Geteuid()
	ca, err := readSecretKeyFile(os.Getenv("CODENAME_RECOVERY_NODE_CA_FILE"), uid, protectedFileLimit)
	if err != nil {
		return result, err
	}
	certificate, tail := pem.Decode(ca)
	if certificate == nil || certificate.Type != "CERTIFICATE" || strings.TrimSpace(string(tail)) != "" {
		return result, cpipc.ErrConfig
	}
	seed, err := readSecretKeyFile(os.Getenv("CODENAME_RECOVERY_NODE_CA_SEED_FILE"), uid, protectedFileLimit)
	if err != nil || len(seed) != ed25519.SeedSize {
		clear(seed)
		return result, cpipc.ErrConfig
	}
	defer clear(seed)
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	parsed, err := x509.ParseCertificate(certificate.Bytes)
	if err != nil {
		return result, err
	}
	key, ok := parsed.PublicKey.(ed25519.PublicKey)
	if !ok {
		return result, cpipc.ErrConfig
	}
	authority, err := pki.New(certificate.Bytes, private)
	if err != nil {
		return result, err
	}
	return RecoveryNodeSigner{Store: store, Installation: installation, Authority: authority, PublicKey: key}, nil
}
