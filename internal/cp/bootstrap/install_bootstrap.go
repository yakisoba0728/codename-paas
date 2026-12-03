package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/rest/middleware"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const initialSetupUsage = "usage: codename-server init [--access local|lan|tailscale] --installation ID --recovery-dsn-file PATH --identity-key-file PATH --management-origin ORIGIN --work-key-id ID --work-public-key-file PATH --work-key-expires-at RFC3339 [--isolation standard|evaluation] [--setup-token-file PATH]\n" +
	"       codename-server init --resume --installation ID --recovery-dsn-file PATH --identity-key-file PATH [--setup-token-file PATH]"

var (
	errInitialSetup = errors.New("invalid initial setup configuration")
	errSetupFile    = errors.New("setup requires a protected token file path")
)

type initialSetup struct {
	resume                       bool
	dsnFile, identityFile, token string
	publicKeyFile                string
	installation                 postgres.InitialInstallation
}

func runInit(ctx context.Context, args []string, stdout, output io.Writer) int {
	if len(args) > 0 {
		name, _, _ := strings.Cut(strings.TrimLeft(args[0], "-"), "=")
		switch name {
		case "api-uid", "worker-uid", "keys-dir", "recovery-kit-file":
			return runSecretKeyCommand("init", args, output)
		}
	}
	cfg, err := parseInitialSetup(args)
	if err != nil {
		_, _ = fmt.Fprintln(output, initialSetupUsage)
		return 2
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		_, _ = fmt.Fprintln(output, "initial setup requires the installation host root user")
		return 2
	}
	if err := cfg.run(ctx); err != nil {
		_, _ = fmt.Fprintln(output, err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, cfg.token)
	return 0
}

func parseInitialSetup(args []string) (initialSetup, error) {
	var cfg initialSetup
	flags := flag.NewFlagSet("init", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.BoolVar(&cfg.resume, "resume", false, "replace the setup token for an unfinished installation")
	flags.StringVar(&cfg.dsnFile, "recovery-dsn-file", "", "private recovery database DSN file")
	flags.StringVar(&cfg.identityFile, "identity-key-file", "", "private API identity key file")
	flags.StringVar(&cfg.token, "setup-token-file", "/etc/codename/setup-token", "private destination for the setup token")
	installation := flags.String("installation", "", "installation UUID")
	flags.StringVar(&cfg.installation.Access, "access", "local", "management access profile")
	flags.StringVar(&cfg.installation.Isolation, "isolation", "standard", "installation isolation profile")
	flags.StringVar(&cfg.installation.Origin, "management-origin", "", "management origin")
	flags.StringVar(&cfg.installation.WorkKeyID, "work-key-id", "", "work signing key ID")
	flags.StringVar(&cfg.publicKeyFile, "work-public-key-file", "", "raw Ed25519 public key file")
	expires := flags.String("work-key-expires-at", "", "work signing key expiration in RFC3339")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return cfg, errInitialSetup
	}
	installationID, err := work.ParseID(*installation)
	if err != nil || installationID == (work.ID{}) || !setupPath(cfg.dsnFile) ||
		!setupPath(cfg.identityFile) || !setupPath(cfg.token) || cfg.token == cfg.dsnFile ||
		cfg.token == cfg.identityFile || cfg.token == cfg.publicKeyFile {
		return cfg, errInitialSetup
	}
	cfg.installation.ID = installationID
	if cfg.resume {
		if !resumeSetupFlags(flags) {
			return cfg, errInitialSetup
		}
		return cfg, nil
	}
	cfg.installation.WorkKeyExpiresAt, err = time.Parse(time.RFC3339, *expires)
	if err != nil || !cfg.installation.WorkKeyExpiresAt.After(time.Now()) || !setupPath(cfg.publicKeyFile) ||
		strings.TrimSpace(cfg.installation.WorkKeyID) == "" || validate.Text(cfg.installation.WorkKeyID, 128) != nil || !validInitialAccess(cfg.installation) {
		return cfg, errInitialSetup
	}
	return cfg, nil
}

func resumeSetupFlags(flags *flag.FlagSet) bool {
	valid := true
	flags.Visit(func(arg *flag.Flag) {
		switch arg.Name {
		case "resume", "installation", "recovery-dsn-file", "identity-key-file", "setup-token-file":
		default:
			valid = false
		}
	})
	return valid
}

func validInitialAccess(install postgres.InitialInstallation) bool {
	if _, err := middleware.ManagementOrigin(install.Origin); err != nil ||
		(install.Isolation != "standard" && install.Isolation != "evaluation") {
		return false
	}
	origin, err := url.Parse(install.Origin)
	if err != nil {
		return false
	}
	host := origin.Hostname()
	addr, _ := netip.ParseAddr(host)
	switch install.Access {
	case "local":
		return host == "localhost" || addr.Unmap().IsLoopback()
	case "lan":
		return origin.Scheme == "https" && (!addr.IsValid() || addr.Unmap().IsPrivate())
	case "tailscale":
		return origin.Scheme == "https" && strings.HasSuffix(host, ".ts.net") && (origin.Port() == "" || origin.Port() == "443")
	default:
		return false
	}
}

func setupPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/"
}

func (cfg initialSetup) run(ctx context.Context) error {
	dsn, err := readSetupInput(cfg.dsnFile, 8192)
	if err != nil {
		return errors.New("initial setup requires a root-owned 0600 recovery DSN file")
	}
	defer clear(dsn)
	identityKey, err := readSetupInput(cfg.identityFile, 32)
	if err != nil || len(identityKey) != 32 {
		clear(identityKey)
		return errors.New("initial setup requires a root-owned 0600 API identity key file")
	}
	defer clear(identityKey)
	return cfg.writeToken(func() (secretvalue.Value, error) {
		return cfg.issue(ctx, strings.TrimSpace(string(dsn)), identityKey)
	})
}

func (cfg initialSetup) issue(ctx context.Context, dsn string, identityKey []byte) (secretvalue.Value, error) {
	store, err := postgres.Open(ctx, dsn, postgres.Recovery, 1)
	if err != nil {
		return secretvalue.Value{}, errors.New("could not open the installation recovery database")
	}
	defer store.Close()
	_, identity, key, err := newAPIIdentity(store, cfg.installation.ID, identityKey)
	if err != nil {
		return secretvalue.Value{}, errInitialSetup
	}
	defer key.Destroy()
	if !cfg.resume {
		if err := cfg.initialize(ctx, store); err != nil {
			return secretvalue.Value{}, err
		}
	}
	actor, err := bootstrapActor(cfg.installation.ID)
	if err != nil {
		return secretvalue.Value{}, errInitialSetup
	}
	request, err := (id.Random{}).New()
	if err != nil {
		return secretvalue.Value{}, errInitialSetup
	}
	token, err := identity.IssueBootstrapToken(ports.WithRequestID(ctx, model.RequestID(request)), actor)
	if err != nil {
		return secretvalue.Value{}, errors.New("could not issue a setup token for this installation")
	}
	return token, nil
}

func (cfg initialSetup) initialize(ctx context.Context, store *postgres.Store) error {
	body, err := readSetupInput(cfg.publicKeyFile, ed25519.PublicKeySize)
	if err != nil || len(body) != ed25519.PublicKeySize || ([ed25519.PublicKeySize]byte(body) == [ed25519.PublicKeySize]byte{}) {
		return errors.New("initial setup requires a 32-byte Ed25519 public key file")
	}
	cfg.installation.WorkPublicKey = ed25519.PublicKey(body)
	if err := store.InitializeInstallation(ctx, cfg.installation); err != nil {
		return errors.New("could not create the installation and register its work signing key")
	}
	return nil
}

func readSetupInput(path string, limit int64) ([]byte, error) {
	root, err := openSigningDirectory(filepath.Dir(path))
	if err != nil {
		return nil, errInitialSetup
	}
	defer func() { _ = root.Close() }()
	file, info, err := validate.OpenRegular(root, filepath.Base(path))
	if err != nil {
		return nil, errInitialSetup
	}
	defer func() { _ = file.Close() }()
	if !validSetupFile(info) || info.Size() < 1 || info.Size() > limit {
		return nil, errInitialSetup
	}
	body, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(body)) != info.Size() {
		clear(body)
		return nil, errInitialSetup
	}
	return body, nil
}

func validSetupFile(info os.FileInfo) bool {
	return info.Mode() == 0o600 && validate.OwnedByUID(info, os.Geteuid())
}

func (cfg initialSetup) writeToken(issue func() (secretvalue.Value, error)) error {
	dir, err := openSigningDirectory(filepath.Dir(cfg.token))
	if err != nil {
		return errSetupFile
	}
	defer func() { _ = dir.Close() }()
	lock, err := dir.Open(".")
	if err != nil {
		return errSetupFile
	}
	defer func() { _ = lock.Close() }()
	if lockKeyDirectory(lock) != nil {
		return errSetupFile
	}
	name := filepath.Base(cfg.token)
	if existing, err := dir.Lstat(name); !errors.Is(err, os.ErrNotExist) && (err != nil || !cfg.resume || !validSetupFile(existing)) {
		return errSetupFile
	}
	if err := saveSetupToken(dir, name, issue); err != nil {
		return err
	}
	if lock.Sync() != nil {
		return errSetupFile
	}
	return nil
}

func saveSetupToken(dir *os.Root, name string, issue func() (secretvalue.Value, error)) error {
	temp := ".setup-token-" + rand.Text()
	file, err := dir.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errSetupFile
	}
	defer func() {
		_ = file.Close()
		_ = dir.Remove(temp)
	}()
	token, err := issue()
	if err != nil {
		return err
	}
	defer token.Destroy()
	err = token.Reveal(func(raw []byte) error {
		_, err := file.Write(raw)
		return err
	})
	if err != nil || file.Sync() != nil || file.Close() != nil || dir.Rename(temp, name) != nil {
		return errSetupFile
	}
	return nil
}
