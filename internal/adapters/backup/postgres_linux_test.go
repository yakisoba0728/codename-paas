package backup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const fixtureArchive = "private postgres stream"

func TestMain(m *testing.M) {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "--no-password" {
		if err := fakePostgres(args); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func fakePostgres(args []string) error {
	last := args[len(args)-1]
	fifo, dump := strings.CutPrefix(last, "--file=")
	root, err := os.OpenRoot(filepath.Dir(fifo))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if dump {
		if !slices.Contains(args, "--no-sync") || !slices.Contains(args, "--role=codename_backup") {
			return ErrPostgres
		}
		out, err := root.OpenFile(filepath.Base(fifo), os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		defer func() { _ = out.Close() }()
		_, err = io.WriteString(out, fixtureArchive)
		return err
	}
	in, err := root.Open(filepath.Base(fifo))
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	body, err := io.ReadAll(in)
	if err != nil || string(body) != fixtureArchive || !slices.Contains(args, "--role=codename_migrator") || !slices.Contains(args, "--single-transaction") || slices.Contains(args, "--role=codename_backup") {
		return ErrPostgres
	}
	return nil
}

func TestPostgresFixedArchivePipes(t *testing.T) {
	dir := privateDir(t)
	bin := postgresFixtureExecutable(t, dir)
	p, err := NewPostgres(bin, bin, dir, "postgres://backup@localhost/db", "", 8*time.Second)
	must(t, err)
	var dump bytes.Buffer
	must(t, p.Dump(t.Context(), &dump))
	if dump.String() != fixtureArchive {
		t.Fatal("dump did not drain the child pipe")
	}
	must(t, p.Restore(t.Context(), &dump))
	requireError(t, p.Restore(t.Context(), strings.NewReader("incomplete")), ErrPostgres)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := p.Restore(ctx, strings.NewReader(fixtureArchive)); err == nil {
		t.Fatal("cancelled restore succeeded")
	}
	p.restore = "relative-restore"
	requireError(t, p.Restore(t.Context(), strings.NewReader(fixtureArchive)), ErrPostgresConfiguration)
}

func postgresFixtureExecutable(t *testing.T, dir string) string {
	t.Helper()
	current, err := os.Executable()
	must(t, err)
	root, err := os.OpenRoot(filepath.Dir(current))
	must(t, err)
	defer func() { _ = root.Close() }()
	binary, err := root.ReadFile(filepath.Base(current))
	must(t, err)
	bin := filepath.Join(dir, "postgres-fixture")
	must(t, os.WriteFile(bin, binary, 0o700))
	return bin
}

func TestPostgresRejectsAmbientAndInlineCredentials(t *testing.T) {
	dir := privateDir(t)
	passfile := filepath.Join(dir, "passfile")
	must(t, os.WriteFile(passfile, nil, 0o600))
	for _, dsn := range []string{
		"postgres://backup:password@localhost/db",
		"postgres://backup@localhost/db?service=personal",
		"postgres://backup@localhost/db?options=-crole%3Dother",
		"postgres://backup@localhost/db?sslmode=verify-full&sslmode=disable",
		"postgres://backup@localhost/db?sslmode=%",
		"https://backup@localhost/db",
		"postgres://backup@localhost/db?host=/var/run/postgresql",
		"postgres://backup@/db?host=relative",
		"postgres://backup@/db?host=/var/run/postgresql,/tmp",
		"postgres://backup@/db",
	} {
		_, err := NewPostgres("", "", dir, dsn, passfile, time.Second)
		requireError(t, err, ErrPostgres)
	}
	dsn, err := postgresConnection("postgres://backup@localhost/db?sslmode=verify-ca", passfile)
	must(t, err)
	if !strings.Contains(dsn, "passfile=") || !strings.Contains(dsn, "sslmode=verify-ca") {
		t.Fatalf("unexpected normalized connection %s", dsn)
	}
	_, err = postgresConnection("postgres://backup@localhost/db", filepath.Join(dir, "missing"))
	requireError(t, err, ErrPostgres)
}

func TestPostgresBundledSocket(t *testing.T) {
	connection, err := postgresConnection("postgresql://backup@/db?host=/var/run/postgresql", "")
	must(t, err)
	parsed, err := url.Parse(connection)
	must(t, err)
	if parsed.Host != "" || parsed.Query().Get("host") != "/var/run/postgresql" {
		t.Fatal("bundled PostgreSQL socket was not preserved")
	}
}

func TestPostgresPreservesPassfileReadFailure(t *testing.T) {
	const passfile = "/proc/self/mem"
	info, err := os.Lstat(passfile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Skip("Linux passfile read failure fixture unavailable")
	}
	_, err = NewPostgres("", "", privateDir(t), "postgres://backup@localhost/db", passfile, time.Second)
	var readErr *os.PathError
	if !errors.As(err, &readErr) || readErr.Op != "read" || !errors.Is(err, ErrPostgres) {
		t.Fatalf("NewPostgres returned %v, want the passfile read failure", err)
	}
}
