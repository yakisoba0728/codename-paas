//go:build integration && linux

package backup_test

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

func TestPostgresBackupRestore(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	conn, err := pgx.Connect(ctx, dsn)
	must(t, err)
	t.Cleanup(func() { _ = conn.Close(t.Context()) })
	_, err = conn.Exec(ctx, "CREATE TABLE history (generation int, accepted int); INSERT INTO history VALUES (2, 10)")
	must(t, err)
	dir := privateDir(t)
	source, targetDSN := toolsFor(t, dir, dsn)
	archiveObjects := memoryObjects{}
	archive, err := backup.NewArchive(archiveObjects, dir, 16*backup.ObjectSize)
	must(t, err)
	recipient, identity, err := backup.GenerateRecoveryKey()
	must(t, err)
	t.Cleanup(identity.Destroy)
	key, sign := newSigningKey(t)
	m, err := archive.Create(ctx, source, installation, now, recipient, sign)
	must(t, err)

	_, err = conn.Exec(ctx, "UPDATE history SET generation = 4, accepted = 23")
	must(t, err)
	_, err = conn.Exec(ctx, "CREATE DATABASE restored TEMPLATE template0")
	must(t, err)
	target, targetConn := targetDSN()
	must(t, archive.Restore(ctx, m, installation, key, identity, target))
	recovered, err := pgx.Connect(ctx, targetConn)
	must(t, err)
	t.Cleanup(func() { _ = recovered.Close(t.Context()) })
	var generation, accepted int
	must(t, recovered.QueryRow(ctx, "SELECT generation, accepted FROM history").Scan(&generation, &accepted))
	if generation != 2 || accepted != 10 {
		t.Fatalf("restored history = %d/%d", generation, accepted)
	}

	files, err := backup.NewLocalWatermarks(dir)
	must(t, err)
	must(t, recovery.RecordCommitted(ctx, files, "api", history(4, 23)))
	restored := history(work.Generation(generation), uint64(accepted))
	regression, err := recovery.CheckHistory(ctx, files, "api", restored, recovery.Head{})
	if !errors.Is(err, trust.ErrHistoryRegressed) {
		t.Fatalf("older restored database was not held: %v", err)
	}
	state, err := recovery.LockedState(restored, 4)
	must(t, err)
	if regression.Source != recovery.LocalWatermark || state.Floor != 4 {
		t.Fatalf("restored database did not preserve independent history floor: %v", state)
	}
	requireError(t, state.WriterState().Check(2), trust.ErrHistoryRegressed)
	objects := archiveObjects
	object := objects["archives/"+m.Digest.String()+"/0"]
	object[len(object)-1] ^= 1
	requireError(t, archive.Restore(ctx, m, installation, key, identity, target), backup.ErrIntegrity)
}

func toolsFor(t *testing.T, dir, dsn string) (*backup.Postgres, func() (*backup.Postgres, string)) {
	t.Helper()
	const bin = "/usr/lib/postgresql/18/bin"
	local, err := url.Parse(dsn)
	must(t, err)
	password, _ := local.User.Password()
	user := local.User.Username()
	local.User = url.User(user)
	passfile := filepath.Join(dir, "passfile")
	must(t, os.WriteFile(passfile, []byte(strings.Join([]string{local.Hostname(), local.Port(), "*", user, password}, ":")+"\n"), 0o600))
	newTool := func() *backup.Postgres {
		t.Helper()
		p, err := backup.NewPostgres(bin+"/pg_dump", bin+"/pg_restore", dir, local.String(), passfile, 30*time.Second)
		must(t, err)
		return p
	}
	return newTool(), func() (*backup.Postgres, string) {
		local.Path = "/restored"
		p := newTool()
		local.User = url.UserPassword(user, password)
		return p, local.String()
	}
}

func history(generation work.Generation, accepted uint64) recovery.History {
	return recovery.History{
		Installation: installation, Generation: generation,
		Organizations: map[work.ID]recovery.OrganizationFloor{{4, 5, 6}: {Accepted: accepted}},
	}
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700))
	return dir
}

func requireError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("error = %v, want %v", got, want)
	}
}
