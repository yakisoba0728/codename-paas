//go:build linux

package bootstrap

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const installDatabaseUsage = "usage: codename-server install database --db-logins-file PATH --installation ID [--goose PATH]"

var errInstallDatabaseConfig = errors.New("database preparation requires a root-owned login configuration for a new installation")

func runInstallDatabase(ctx context.Context, args []string, stdout, output io.Writer) int {
	flags := flag.NewFlagSet("install database", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	config := flags.String("db-logins-file", "", "")
	install := flags.String("installation", "", "")
	goose := flags.String("goose", "/usr/local/libexec/codename/goose", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !localRoot() || !setupPath(*config) || !setupPath(*goose) {
		_, _ = fmt.Fprintln(output, installDatabaseUsage)
		return 2
	}
	installation, err := work.ParseID(*install)
	if err != nil || installation == (work.ID{}) {
		_, _ = fmt.Fprintln(output, installDatabaseUsage)
		return 2
	}
	directory, err := PrepareInstallDatabase(ctx, *config, *goose, installation, output)
	if err != nil {
		_, _ = fmt.Fprintln(output, err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, directory)
	return 0
}

// PrepareInstallDatabase prepares the role credentials and database that init
// and the four control-plane processes use.
func PrepareInstallDatabase(ctx context.Context, configuration, goose string, installation work.ID, output io.Writer) (string, error) {
	config, address, err := initialDatabaseConfig(configuration)
	if err != nil {
		return "", err
	}
	if installation == (work.ID{}) || !setupPath(goose) {
		return "", errInstallDatabaseConfig
	}
	parent, err := openSigningDirectory(config.Directory)
	if err != nil {
		return "", errInstallDatabaseConfig
	}
	defer func() { _ = parent.Close() }()
	lock, err := parent.Open(".")
	if err != nil {
		return "", errInstallDatabaseConfig
	}
	defer func() { _ = lock.Close() }()
	if lockKeyDirectory(lock) != nil {
		return "", errors.New("database credentials are being prepared in this directory")
	}
	directory := filepath.Join(config.Directory, "initial")
	if err := ensureInitialDatabaseFiles(config, address, directory); err != nil {
		return "", err
	}
	logins, connections, err := loadInitialDatabaseFiles(config, address, directory)
	if err != nil {
		return "", err
	}
	if err := postgres.PrepareInstallationDatabase(ctx, address.String(), logins); err != nil {
		return "", err
	}
	if err := verifyInstallationLogins(ctx, connections); err != nil {
		return "", err
	}
	if err := migrateInstallation(ctx, connections["migrator"], goose, installation, output); err != nil {
		return "", err
	}
	return directory, nil
}

func initialDatabaseConfig(path string) (recoveryDatabaseConfig, *url.URL, error) {
	config, err := readRecoveryDatabaseConfig(path)
	if err != nil {
		return config, nil, err
	}
	for _, entry := range config.Roles {
		if entry.Login != "" {
			return config, nil, errInstallDatabaseConfig
		}
	}
	body, err := readSecretKeyFile(config.DSNFile, 0, 8192)
	if err != nil {
		return config, nil, errInstallDatabaseConfig
	}
	defer clear(body)
	address, err := url.Parse(strings.TrimSpace(string(body)))
	if err != nil || address.User == nil || len(address.Path) < 2 || address.Fragment != "" ||
		(address.Scheme != "postgres" && address.Scheme != "postgresql") ||
		strings.ContainsAny(address.Host, ",%") || strings.Contains(address.Path[1:], "/") {
		return config, nil, errInstallDatabaseConfig
	}
	return config, address, nil
}

func ensureInitialDatabaseFiles(config recoveryDatabaseConfig, server *url.URL, directory string) error {
	info, err := os.Lstat(directory)
	if err == nil && info.IsDir() && validate.OwnedByRoot(info) {
		switch mode := info.Mode(); {
		case mode == os.ModeDir|credentialDirectoryMode:
			return nil
		case mode == os.ModeDir|0o711:
			return publishCredentialDirectory(config.Directory, directory)
		}
	}
	if !errors.Is(err, os.ErrNotExist) {
		return errInstallDatabaseConfig
	}
	staged, err := stageRecoveryDatabaseFiles(config, server.String(), server)
	if err != nil {
		return err
	}
	if err := os.Rename(staged.directory, directory); err != nil {
		_ = os.RemoveAll(staged.directory)
		return errInstallDatabaseConfig
	}
	return syncCredentialDirectory(config.Directory)
}

func loadInitialDatabaseFiles(config recoveryDatabaseConfig, server *url.URL, directory string) ([]postgres.LoginReplacement, map[string]string, error) {
	root, err := openSigningDirectory(directory)
	if err != nil {
		return nil, nil, errInstallDatabaseConfig
	}
	defer func() { _ = root.Close() }()
	logins := make([]postgres.LoginReplacement, 0, len(config.Roles))
	connections := make(map[string]string, len(config.Roles))
	for role, entry := range config.Roles {
		connection, err := readInitialCredential(root, role+".dsn", entry.UID)
		if err != nil {
			return nil, nil, fmt.Errorf("could not read the %s credential: %w", role, err)
		}
		address, err := url.Parse(connection)
		if err != nil || address.User == nil {
			return nil, nil, errInstallDatabaseConfig
		}
		password, _ := address.User.Password()
		login := postgres.LoginReplacement{Base: "codename_" + role, Login: address.User.Username(), Password: password}
		if role == "backup" {
			passfile, err := readInitialCredential(root, "backup.passfile", entry.UID)
			if err != nil {
				return nil, nil, fmt.Errorf("could not read the backup passfile: %w", err)
			}
			login.Password = passfile[strings.LastIndexByte(passfile, ':')+1:]
			if passfile != databaseBackupPassfile(*address, login) {
				return nil, nil, errInstallDatabaseConfig
			}
		}
		expected, err := databaseLoginURL(server, login)
		if role == "backup" {
			expected.User = url.User(login.Login)
		}
		if err != nil || !strings.HasPrefix(login.Login, "cn_"+role+"_") || expected.String() != connection {
			return nil, nil, errInstallDatabaseConfig
		}
		logins = append(logins, login)
		connections[role] = connection
	}
	return logins, connections, nil
}

func readInitialCredential(root *os.Root, name string, uid int) (string, error) {
	file, info, err := validate.OpenRegular(root, name)
	if err != nil {
		return "", errInstallDatabaseConfig
	}
	defer func() { _ = file.Close() }()
	if info.Mode() != 0o600 || !validate.OwnedByUID(info, uid) || info.Size() < 1 || info.Size() > 8192 {
		return "", errInstallDatabaseConfig
	}
	body, err := io.ReadAll(io.LimitReader(file, 8193))
	defer clear(body)
	if err != nil || int64(len(body)) != info.Size() {
		return "", errInstallDatabaseConfig
	}
	return strings.TrimSpace(string(body)), nil
}

func verifyInstallationLogins(ctx context.Context, connections map[string]string) error {
	for _, role := range []postgres.Role{postgres.API, postgres.Worker, postgres.Gateway, postgres.Signer, postgres.Recovery, postgres.Migrator} {
		dsn := connections[strings.TrimPrefix(string(role), "codename_")]
		store, err := postgres.Open(ctx, dsn, role, 1)
		if err != nil {
			return fmt.Errorf("could not verify %s login: %w", role, err)
		}
		store.Close()
	}
	return nil
}

func migrateInstallation(ctx context.Context, dsn, goose string, installation work.ID, output io.Writer) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	waiting := false
	for {
		err := expandSchema(ctx, dsn, goose, installation)
		if !errors.Is(err, ports.ErrMigrationBusy) {
			return err
		}
		if !waiting {
			_, _ = fmt.Fprintln(output, "waiting for the database migration executor")
			waiting = true
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
