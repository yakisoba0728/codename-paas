//go:build linux

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"io"
	"os"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func isRestoreFenceFlag(value string) bool {
	name, _, _ := strings.Cut(value, "=")
	switch name {
	case "--recovery-key", "--previous-cp-stopped", "--node-ca", "--work-key":
		return true
	default:
		return false
	}
}

type restoreTrustOptions struct {
	verb, recoveryKey, nodeCA, workKey string
	reason, operatorSession            string
	previousStopped, emergency         bool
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
	} else {
		flags.BoolVar(&input.emergency, "break-glass", false, "revoke restored credentials after unavailable checkpoint evidence")
		flags.StringVar(&input.reason, "reason", "", "reason for emergency recovery")
		flags.StringVar(&input.operatorSession, "operator-session-file", "", "root-owned MFA session credential file")
	}
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || input.recoveryKey == "" ||
		(input.verb == "continue" && (!input.previousStopped || input.nodeCA == "" || input.workKey == "")) {
		return restoreTrustOptions{}, errUsage
	}
	if input.emergency != (input.reason != "" && input.operatorSession != "") ||
		(!input.emergency && (input.reason != "" || input.operatorSession != "")) {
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
		if input.emergency {
			return runRestoreEmergency(ctx, service, install, input, key, output)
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
			return agentwire.EncodeTrustTransition(install, old, next, manifest, keyID, key.Sign)
		}})
}

func runRestoreEmergency(ctx context.Context, store *postgres.RecoveryStore, installation work.ID,
	options restoreTrustOptions, key *signing.Ed25519, output io.Writer) error {
	operator, err := authenticateEmergencyOperator(ctx, installation, options.operatorSession)
	if err != nil {
		return err
	}
	public := key.PublicKey()
	report, err := store.BreakGlass(ctx, installation, postgres.RecoveryEmergency{
		Session: operator, Key: public[:], Sign: key.Sign, Reason: options.reason,
	})
	if err != nil {
		return err
	}
	status, err := store.Status(ctx, installation)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(struct {
		Status   recovery.Status          `json:"status"`
		Affected postgres.EmergencyReport `json:"affected"`
	}{status, report})
}

func authenticateEmergencyOperator(ctx context.Context, installation work.ID, path string) (ports.HumanSession, error) {
	raw, err := readKeyFile(path, 0)
	if err != nil {
		return ports.HumanSession{}, recovery.ErrRestore
	}
	defer clear(raw)
	store, err := openCheckpointDB(ctx, os.Getenv("CODENAME_DATABASE_DSN_FILE"), postgres.API)
	if err != nil {
		return ports.HumanSession{}, err
	}
	defer store.Close()
	_, identity, key, err := openAPIIdentity(store, installation, os.Getenv("CODENAME_IDENTITY_KEY_FILE"))
	if err != nil {
		return ports.HumanSession{}, err
	}
	defer key.Destroy()
	sessionToken := secretvalue.New(raw)
	defer sessionToken.Destroy()
	return identity.AuthenticateSession(ctx, sessionToken)
}
