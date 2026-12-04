package backup

import (
	"context"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports"
)

var (
	ErrPostgres              = errors.New("postgres backup command failed")
	ErrPostgresConfiguration = errors.New("postgres backup command configuration rejected")
	ErrPostgresInputIO       = errors.New("postgres backup executable input I/O failed")
)

type backupSnapshot func(context.Context, string, func(context.Context, string) error) (ports.BackupDatabaseEvidence, error)

var postgresSnapshot = regexp.MustCompile(`^[0-9A-Fa-f]+-[0-9A-Fa-f]+-[0-9]+$`)

type Postgres struct {
	dump, restore   string
	dir, connection string
	timeout         time.Duration
	snapshot        backupSnapshot
}

// NewPostgres takes local configuration. Passwords live in the provisioned libpq passfile.
func NewPostgres(dump, restore, dir, dsn, passfile string, timeout time.Duration) (*Postgres, error) {
	connection, err := postgresConnection(dsn, passfile)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		return nil, ErrPostgres
	}
	if err := checkPrivateDirectory(dir); err != nil {
		return nil, errors.Join(ErrPostgres, err)
	}
	return &Postgres{dump: dump, restore: restore, dir: dir, connection: connection, timeout: timeout}, nil
}

func postgresConnection(dsn, passfile string) (string, error) {
	connection, err := url.Parse(dsn)
	if err != nil || (connection.Scheme != "postgres" && connection.Scheme != "postgresql") ||
		connection.User == nil || connection.User.Username() == "" || len(connection.Path) < 2 || connection.Fragment != "" || connection.RawPath != "" ||
		strings.ContainsAny(connection.Host, ",%") || strings.Contains(connection.Path[1:], "/") {
		return "", ErrPostgres
	}
	if _, ok := connection.User.Password(); ok {
		return "", ErrPostgres
	}
	err = validatePassfile(passfile)
	if err != nil {
		return "", err
	}
	query, err := postgresOptions(connection)
	if err != nil {
		return "", err
	}
	if query.Get("sslmode") == "" {
		query.Set("sslmode", "verify-full")
	}
	if passfile == "" {
		passfile = os.DevNull
	}
	query.Set("passfile", passfile)
	connection.RawQuery = query.Encode()
	if validate.Text(connection.String(), 8192) != nil {
		return "", ErrPostgres
	}
	return connection.String(), nil
}

func postgresOptions(connection *url.URL) (url.Values, error) {
	query, err := url.ParseQuery(connection.RawQuery)
	if err != nil {
		return nil, ErrPostgres
	}
	for key, values := range query {
		if len(values) != 1 || values[0] == "" {
			return nil, ErrPostgres
		}
		switch key {
		case "host", "sslmode", "sslrootcert", "sslcert", "sslkey", "connect_timeout":
		default:
			return nil, ErrPostgres
		}
	}
	socket := query.Get("host")
	if socket == "" {
		if connection.Hostname() == "" {
			return nil, ErrPostgres
		}
	} else if connection.Host != "" || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || strings.Contains(socket, ",") {
		return nil, ErrPostgres
	}
	return query, nil
}

func validatePassfile(passfile string) error {
	if passfile == "" {
		return nil
	}
	if !filepath.IsAbs(passfile) {
		return ErrPostgres
	}
	root, err := os.OpenRoot(filepath.Dir(passfile))
	if err != nil {
		return errors.Join(ErrPostgres, err)
	}
	defer func() { _ = root.Close() }()
	file, info, err := validate.OpenRegular(root, filepath.Base(passfile))
	if err != nil {
		return errors.Join(ErrPostgres, err)
	}
	defer func() { _ = file.Close() }()
	if info.Mode().Perm() != 0o600 || !validate.OwnedByRootOrUser(info) {
		return ErrPostgres
	}
	// pgx can discard passfile read errors before attempting authentication.
	if _, err := io.Copy(io.Discard, file); err != nil {
		return errors.Join(ErrPostgres, err)
	}
	return nil
}

func (p Postgres) WithSnapshotEvidence(capture backupSnapshot) *Postgres {
	p.snapshot = capture
	return &p
}

func (p *Postgres) Dump(ctx context.Context, out io.Writer) error {
	return p.dumpSnapshot(ctx, out, "")
}

func (p *Postgres) DumpWithEvidence(ctx context.Context, out io.Writer) (*ports.BackupDatabaseEvidence, error) {
	if p.snapshot == nil {
		return nil, p.Dump(ctx, out)
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	evidence, err := p.snapshot(ctx, p.connection, func(ctx context.Context, snapshot string) error {
		if !postgresSnapshot.MatchString(snapshot) {
			return ErrPostgres
		}
		return p.dumpSnapshot(ctx, out, snapshot)
	})
	if err != nil {
		return nil, err
	}
	return &evidence, nil
}

func (p *Postgres) dumpSnapshot(ctx context.Context, out io.Writer, snapshot string) error {
	return p.run(ctx, true, snapshot, func(stream *os.File) error {
		_, err := io.Copy(out, stream)
		return err
	})
}

// Restore loads into a fresh, isolated CP database with its database roles already provisioned.
func (p *Postgres) Restore(ctx context.Context, archive io.Reader) error {
	return p.run(ctx, false, "", func(stream *os.File) error {
		_, err := io.Copy(stream, archive)
		return err
	})
}

func (p *Postgres) run(ctx context.Context, dump bool, snapshot string, copyArchive func(*os.File) error) error {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	dir, err := os.MkdirTemp(p.dir, "postgres-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	fifo := filepath.Join(dir, "archive")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		return &os.PathError{Op: "mkfifo", Path: fifo, Err: err}
	}
	executable, args, err := p.executable(dir, fifo, dump, snapshot)
	if err != nil {
		return executableConfigurationError(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	run := func() error {
		_, err := executable.Run(ctx, nil, args...)
		if errors.Is(err, execargv.ErrPolicy) {
			return executableConfigurationError(err)
		}
		if err != nil {
			return ErrPostgres
		}
		return nil
	}
	if dump {
		return dumpPipe(root, run, copyArchive, cancel)
	}
	return restorePipe(ctx, root, run, copyArchive, cancel)
}

func executableConfigurationError(err error) error {
	if errors.Is(err, execargv.ErrPolicyIO) {
		return errors.Join(ErrPostgresConfiguration, ErrPostgresInputIO)
	}
	return errors.Join(ErrPostgresConfiguration, err)
}

func dumpPipe(root *os.Root, run func() error, copyArchive func(*os.File) error, cancel context.CancelFunc) error {
	stream, err := root.OpenFile("archive", os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = stream.Close() }()
	// Keep the reader from seeing EOF before pg_dump opens the FIFO.
	guard, err := root.OpenFile("archive", os.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	result := make(chan error, 1)
	go func() {
		err := run()
		_ = guard.Close()
		result <- err
	}()
	err = copyArchive(stream)
	if err != nil {
		cancel()
	}
	return errors.Join(err, <-result)
}

func restorePipe(ctx context.Context, root *os.Root, run func() error, copyArchive func(*os.File) error, cancel context.CancelFunc) error {
	result := make(chan error, 1)
	exited := make(chan struct{})
	go func() {
		result <- run()
		close(exited)
	}()
	stream, err := waitForRestoreReader(ctx, root, exited)
	if err != nil {
		cancel()
		return errors.Join(err, <-result)
	}
	err = copyArchive(stream)
	if errors.Is(err, syscall.EPIPE) {
		err = ErrPostgres
	}
	closeErr := stream.Close()
	if err != nil {
		cancel()
	}
	return errors.Join(err, closeErr, <-result)
}

func waitForRestoreReader(ctx context.Context, root *os.Root, exited <-chan struct{}) (*os.File, error) {
	timer := time.NewTicker(10 * time.Millisecond)
	defer timer.Stop()
	for {
		file, err := root.OpenFile("archive", os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if !errors.Is(err, syscall.ENXIO) {
			return file, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-exited:
			return nil, ErrPostgres
		case <-timer.C:
		}
	}
}

func (p *Postgres) executable(dir, fifo string, dump bool, snapshot string) (execargv.ApprovedExecutable, []string, error) {
	program := p.dump
	args := []string{"--no-password", "--dbname=" + p.connection, "--role=codename_backup", "--format=custom", "--no-sync",
		"--schema=codename", "--schema=codename_queue", "--schema=codename_migrations", "--file=" + fifo}
	if snapshot != "" {
		args = append(args, "--snapshot="+snapshot)
	}
	if !dump {
		program = p.restore
		args = []string{"--no-password", "--dbname=" + p.connection, "--role=codename_migrator", "--single-transaction", "--exit-on-error", "--format=custom", fifo}
	}
	executable, err := execargv.Approve(execargv.Policy{
		Path: program, Directory: dir, Timeout: p.timeout, MaxOutput: 64 << 10,
		AllowArgs: func(actual []string) bool { return slices.Equal(actual, args) },
	})
	return executable, args, err
}
