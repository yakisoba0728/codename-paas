//go:build linux

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/backup"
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
	verb, recoveryKey, nodeCA, workKey      string
	reason, operatorSession, databaseLogins string
	previousStopped, emergency              bool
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
		flags.StringVar(&input.databaseLogins, "db-logins-file", "", "root-owned database login rotation configuration")
		flags.BoolVar(&input.emergency, "break-glass", false, "revoke restored credentials after unavailable checkpoint evidence")
		flags.StringVar(&input.reason, "reason", "", "reason for emergency recovery")
		flags.StringVar(&input.operatorSession, "operator-session-file", "", "root-owned MFA session credential file")
	}
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || input.recoveryKey == "" ||
		(input.verb == "continue" && (!input.previousStopped || input.nodeCA == "" || input.workKey == "")) {
		return restoreTrustOptions{}, errUsage
	}
	if input.emergency != (input.reason != "" && input.operatorSession != "" && input.databaseLogins != "") ||
		(!input.emergency && (input.reason != "" || input.operatorSession != "" || input.databaseLogins != "")) {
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
		seed, err := readSecretKeyFile(input.recoveryKey, 0, protectedFileLimit)
		if err != nil {
			return err
		}
		defer clear(seed)
		key, err := signing.NewEd25519(seed)
		if err != nil {
			return recovery.ErrRestore
		}
		if input.emergency {
			return runRestoreEmergency(ctx, install, input, key, output)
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
	caFile, err := readSecretKeyFile(input.nodeCA, 0, protectedFileLimit)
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
	workKey, err := readSecretKeyFile(input.workKey, 0, protectedFileLimit)
	if err != nil || len(workKey) != ed25519.PublicKeySize {
		return recovery.ErrRestore
	}
	fence := postgres.RecoveryFence{PreviousCPStopped: input.previousStopped, NodeCA: ca, WorkKey: workKey, Key: public[:], Sign: key.Sign,
		Proof: func(keyID string, old, next work.Generation, manifest work.Digest) ([]byte, error) {
			return agentwire.EncodeTrustTransition(install, old, next, manifest, keyID, key.Sign)
		}}
	if _, err := os.Lstat(verifiedCheckpointRecipient); errors.Is(err, os.ErrNotExist) {
		return service.Fence(ctx, install, fence)
	}
	return withCheckpointKeyFiles(func(files checkpointKeyFiles) error {
		recipient, err := readSecretKeyFile(verifiedCheckpointRecipient, 0, recipientKeyLimit)
		if err != nil {
			return err
		}
		if !backup.CheckpointRecipientValid(string(recipient)) {
			return recovery.ErrCheckpoint
		}
		files.recipient = string(recipient)
		fence.CheckpointFiles = files
		return service.Fence(ctx, install, fence)
	})
}

func runRestoreEmergency(ctx context.Context, installation work.ID,
	options restoreTrustOptions, key *signing.Ed25519, output io.Writer) error {
	operator, err := authenticateEmergencyOperator(ctx, installation, options.operatorSession)
	if err != nil {
		return err
	}
	files, err := prepareRecoveryDatabaseFiles(options.databaseLogins)
	if err != nil {
		return err
	}
	dsn, err := readAPISecret(os.Getenv("CODENAME_RECOVERY_DATABASE_DSN_FILE"), 4096)
	if err != nil || !postgres.SameRestoreDatabase(files.admin, strings.TrimSpace(string(dsn))) {
		clear(dsn)
		_ = os.RemoveAll(files.directory)
		return errRecoveryDatabaseFiles
	}
	clear(dsn)
	public := key.PublicKey()
	report, err := postgres.BreakGlassAndRotate(ctx, files.admin, installation, postgres.RecoveryEmergency{
		Session: operator, Key: public[:], Sign: key.Sign, Reason: options.reason,
	}, files.logins)
	if err != nil {
		return fmt.Errorf("database credentials at %s: %w", files.directory, err)
	}
	status, err := rotatedRecoveryStatus(ctx, installation, files)
	if err != nil {
		return fmt.Errorf("database credentials at %s: %w", files.directory, err)
	}
	return json.NewEncoder(output).Encode(struct {
		Status              recovery.Status          `json:"status"`
		Affected            postgres.EmergencyReport `json:"affected"`
		DatabaseCredentials string                   `json:"databaseCredentials"`
	}{status, report, files.directory})
}

func rotatedRecoveryStatus(ctx context.Context, installation work.ID, files recoveryDatabaseFiles) (recovery.Status, error) {
	store, err := postgres.Open(ctx, files.recoveryDSN, postgres.Recovery, 1)
	if err != nil {
		return recovery.Status{}, err
	}
	defer store.Close()
	service, err := postgres.NewLocalRecoveryStore(store)
	if err != nil {
		return recovery.Status{}, err
	}
	return service.Status(ctx, installation)
}

func authenticateEmergencyOperator(ctx context.Context, installation work.ID, path string) (ports.HumanSession, error) {
	raw, err := readSecretKeyFile(path, 0, protectedFileLimit)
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
