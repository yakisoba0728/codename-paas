//go:build linux

package bootstrap

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
)

var errRecoveryDatabaseFiles = errors.New("recovery requires a root-owned database login configuration and a private database administrator DSN file")

type recoveryDatabaseConfig struct {
	DSNFile   string                       `json:"dsn_file"`
	Directory string                       `json:"directory"`
	Roles     map[string]recoveryLoginFile `json:"roles"`
}

type recoveryLoginFile struct {
	UID   int    `json:"uid"`
	Login string `json:"previous_login"`
}

type recoveryDatabaseFiles struct {
	admin, directory, recoveryDSN string
	logins                        []postgres.LoginReplacement
}

func prepareRecoveryDatabaseFiles(path string) (recoveryDatabaseFiles, error) {
	config, err := readRecoveryDatabaseConfig(path)
	if err != nil {
		return recoveryDatabaseFiles{}, err
	}
	dsn, err := readSecretKeyFile(config.DSNFile, 0, protectedFileLimit)
	if err != nil {
		return recoveryDatabaseFiles{}, localKeyRestoreFailure(err)
	}
	defer clear(dsn)
	admin := strings.TrimSpace(string(dsn))
	address, err := url.Parse(admin)
	if err != nil || address.User == nil || len(address.Path) < 2 ||
		(address.Scheme != "postgres" && address.Scheme != "postgresql") ||
		strings.ContainsAny(address.Host, ",%") || strings.Contains(address.Path[1:], "/") {
		return recoveryDatabaseFiles{}, errcode.New(errcode.REQ006, errRecoveryDatabaseFiles)
	}
	if _, err := url.ParseQuery(address.RawQuery); err != nil {
		return recoveryDatabaseFiles{}, errcode.New(errcode.REQ006, err)
	}
	return stageRecoveryDatabaseFiles(config, admin, address)
}

func readRecoveryDatabaseConfig(path string) (recoveryDatabaseConfig, error) {
	var config recoveryDatabaseConfig
	raw, err := readSecretKeyFile(path, 0, protectedFileLimit)
	if err != nil {
		return recoveryDatabaseConfig{}, localKeyRestoreFailure(err)
	}
	defer clear(raw)
	if json.Unmarshal(raw, &config) != nil || !config.valid() {
		return recoveryDatabaseConfig{}, errcode.New(errcode.REQ006, errRecoveryDatabaseFiles)
	}
	info, err := os.Lstat(config.Directory)
	if err != nil {
		return recoveryDatabaseConfig{}, localKeyRestoreFailure(err)
	}
	if !info.IsDir() || info.Mode().Perm()&0o022 != 0 || !validate.OwnedByRoot(info) {
		return recoveryDatabaseConfig{}, errcode.New(errcode.REQ006, errRecoveryDatabaseFiles)
	}
	return config, nil
}

func (config recoveryDatabaseConfig) valid() bool {
	if !filepath.IsAbs(config.Directory) || filepath.Clean(config.Directory) != config.Directory || len(config.Roles) != 7 {
		return false
	}
	seen := make(map[int]bool, 4)
	for _, role := range []string{"api", "worker", "signer", "gateway"} {
		uid := config.Roles[role].UID
		if uid <= 0 || uint64(uid) >= math.MaxUint32 || seen[uid] {
			return false
		}
		seen[uid] = true
	}
	for _, role := range []string{"recovery", "backup", "migrator"} {
		file, ok := config.Roles[role]
		if !ok || file.UID != 0 {
			return false
		}
	}
	return true
}

func stageRecoveryDatabaseFiles(config recoveryDatabaseConfig, admin string, address *url.URL) (recoveryDatabaseFiles, error) {
	directory, err := os.MkdirTemp(config.Directory, "database-")
	if err != nil {
		return recoveryDatabaseFiles{}, errcode.New(errcode.PLATFORM001, err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		_ = os.RemoveAll(directory)
		return recoveryDatabaseFiles{}, errcode.New(errcode.PLATFORM001, err)
	}
	defer func() { _ = root.Close() }()
	files := recoveryDatabaseFiles{admin: admin, directory: directory}
	for role, file := range config.Roles {
		login := postgres.LoginReplacement{Base: "codename_" + role, Previous: file.Login,
			Login: "cn_" + role + "_" + strings.ToLower(rand.Text()), Password: rand.Text()}
		connection, err := stageDatabaseLogin(root, role, file.UID, address, login)
		if err != nil {
			_ = os.RemoveAll(directory)
			return recoveryDatabaseFiles{}, errcode.New(errcode.PLATFORM001, err)
		}
		if role == "recovery" {
			files.recoveryDSN = connection
		}
		files.logins = append(files.logins, login)
	}
	if err := publishCredentialDirectory(config.Directory, directory); err != nil {
		_ = os.RemoveAll(directory)
		return recoveryDatabaseFiles{}, errcode.New(errcode.PLATFORM001, err)
	}
	return files, nil
}

const credentialDirectoryMode = 0o755

func publishCredentialDirectory(parent, directory string) error {
	// Role processes open this directory before reading their owner-only files.
	if err := os.Chmod(directory, credentialDirectoryMode); err != nil {
		return err
	}
	for _, path := range []string{directory, parent} {
		if err := syncCredentialDirectory(path); err != nil {
			return err
		}
	}
	return nil
}

func syncCredentialDirectory(path string) error {
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func stageDatabaseLogin(root *os.Root, role string, uid int, server *url.URL, login postgres.LoginReplacement) (string, error) {
	address, err := databaseLoginURL(server, login)
	if err != nil {
		return "", err
	}
	if role == "backup" {
		address.User = url.User(login.Login)
		if err := writeDatabaseCredential(root, "backup.passfile", uid, databaseBackupPassfile(address, login)); err != nil {
			return "", err
		}
	}
	connection := address.String()
	return connection, writeDatabaseCredential(root, role+".dsn", uid, connection)
}

func databaseLoginURL(server *url.URL, login postgres.LoginReplacement) (url.URL, error) {
	address := *server
	query, err := url.ParseQuery(address.RawQuery)
	if err != nil {
		return url.URL{}, err
	}
	for key := range query {
		switch key {
		case "sslmode", "sslrootcert", "connect_timeout", "host":
		default:
			query.Del(key)
		}
	}
	if query.Get("sslmode") == "" {
		query.Set("sslmode", "verify-full")
	}
	address.RawQuery = query.Encode()
	address.User = url.UserPassword(login.Login, login.Password)
	return address, nil
}

func databaseBackupPassfile(address url.URL, login postgres.LoginReplacement) string {
	host, port := address.Hostname(), address.Port()
	if host == "" {
		host = "*"
	}
	if port == "" {
		port = "5432"
	}
	escape := strings.NewReplacer(`\`, `\\`, ":", `\:`)
	return strings.Join([]string{escape.Replace(host), port, escape.Replace(address.Path[1:]), login.Login, login.Password}, ":")
}

func writeDatabaseCredential(root *os.Root, path string, uid int, value string) error {
	file, err := root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, write := file.WriteString(value + "\n")
	return errors.Join(write, file.Chmod(0o600), file.Chown(uid, -1), file.Sync(), file.Close())
}

func runDatabaseLoginRotation(ctx context.Context, args []string, output io.Writer) int {
	flags := flag.NewFlagSet("rotate-db-logins", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	config := flags.String("db-logins-file", "", "root-owned database login rotation configuration")
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if !localRoot() || err != nil || installation == (work.ID{}) || flags.Parse(args) != nil ||
		flags.NArg() != 0 || *config == "" {
		_, _ = fmt.Fprintln(output, "usage: codename-server install rotate-db-logins --db-logins-file <file> (local root, locked installation)")
		return 2
	}
	files, err := prepareRecoveryDatabaseFiles(*config)
	if err != nil {
		return reportCheckpointError(output, err)
	}
	if err := postgres.RotateLockedLogins(ctx, files.admin, installation, files.logins); err != nil {
		return reportCheckpointError(output, fmt.Errorf("database credentials at %s: %w", files.directory, err))
	}
	_, _ = fmt.Fprintln(output, files.directory)
	return 0
}
