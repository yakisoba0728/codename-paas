//go:build linux

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"io"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/domain/recovery"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

type restoreTrustOptions struct {
	verb, recoveryKey, nodeCA, workKey string
	previousStopped                    bool
}

func parseRestoreTrust(args []string) (restoreTrustOptions, error) {
	var input restoreTrustOptions
	input.verb = args[0]
	flags := flag.NewFlagSet(input.verb, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&input.recoveryKey, "recovery-key", "", "local 0400 recovery signing seed file")
	if input.verb == "continue" {
		flags.BoolVar(&input.previousStopped, "previous-cp-stopped", false, "confirm that the previous control plane has stopped")
		flags.StringVar(&input.nodeCA, "node-ca", "", "new Ed25519 CA certificate PEM file")
		flags.StringVar(&input.workKey, "work-key", "", "new raw Ed25519 work signing public key file")
	}
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || input.recoveryKey == "" ||
		(input.verb == "continue" && (!input.previousStopped || input.nodeCA == "" || input.workKey == "")) {
		return restoreTrustOptions{}, errUsage
	}
	return input, nil
}

func runRestoreTrustCommand(ctx context.Context, args []string, output io.Writer) int {
	input, err := parseRestoreTrust(args)
	if err != nil {
		return reportCheckpointError(output, err)
	}
	return withLocalRestore(ctx, output, func(ctx context.Context, _ *postgres.Store, service *postgres.RecoveryStore, install work.ID) error {
		seed, err := readKeyFile(input.recoveryKey, 0)
		if err != nil {
			return err
		}
		defer clear(seed)
		key, err := signing.NewEd25519(seed)
		if err != nil {
			return recovery.ErrRestore
		}
		if err := input.apply(ctx, service, install, key); err != nil {
			return err
		}
		return writeRestoreStatus(output, service, ctx, install)
	})
}

func (input restoreTrustOptions) apply(ctx context.Context, service *postgres.RecoveryStore, install work.ID, key *signing.Ed25519) error {
	public := key.PublicKey()
	if input.verb == "unlock" {
		return service.Unlock(ctx, install, public[:], key.Sign)
	}
	caFile, err := readKeyFile(input.nodeCA, 0)
	if err != nil {
		return err
	}
	block, tail := pem.Decode(caFile)
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(tail)) != "" {
		return recovery.ErrRestore
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return recovery.ErrRestore
	}
	workKey, err := readKeyFile(input.workKey, 0)
	if err != nil || len(workKey) != ed25519.PublicKeySize {
		return recovery.ErrRestore
	}
	return service.Fence(ctx, install, postgres.RecoveryFence{PreviousCPStopped: input.previousStopped, NodeCA: ca, WorkKey: workKey, Key: public[:], Sign: key.Sign,
		Proof: func(keyID string, old, next work.Generation, manifest work.Digest) ([]byte, error) {
			return encodeRecoveryTransition(install, key, keyID, old, next, manifest)
		}})
}

func encodeRecoveryTransition(install work.ID, key *signing.Ed25519, keyID string, old, next work.Generation, manifest work.Digest) ([]byte, error) {
	transition := &agentv1.TrustTransition{InstallationId: install.String(), PreviousGeneration: uint64(old),
		TrustGeneration: uint64(next), TrustManifestDigest: manifest[:], KeyId: keyID}
	body, err := workcodec.SigningInput(transition)
	if err != nil {
		return nil, err
	}
	transition.Signature, err = key.Sign(body)
	if err != nil {
		return nil, err
	}
	return workcodec.Canonical(transition)
}
