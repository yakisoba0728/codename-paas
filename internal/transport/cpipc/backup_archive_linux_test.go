package cpipc

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

func TestBackupPreflightCauseStaysWithLocalExecutor(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "archive.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	uid := uint32(os.Geteuid())
	reason := errors.New("local preflight reason fixture")
	result := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptUnix()
		if err == nil {
			_, err = archiveCall(ctx, conn, uid, func(context.Context, ports.BackupArchiveRequest) (ports.BackupArchiveResult, error) {
				return ports.BackupArchiveResult{}, errcode.New(errcode.BACKUP001, reason)
			})
		}
		result <- err
	}()
	input := ports.BackupArchiveRequest{
		Installation: ports.ID{1}, Organization: ports.ID{2}, Operation: ports.ID{3},
		Destination: ports.ID{4}, Credential: ports.ID{5}, CredentialProof: ports.Digest{1},
		Artifact: ports.Digest{2}, Manifest: ports.Digest{3},
	}
	_, err = call[ports.BackupArchiveRequest, ports.BackupArchiveResult](ctx, Endpoint{Path: path, PeerUID: uid}, backupArchiveCall, input)
	if !errors.Is(err, errcode.BACKUP001) || errors.Is(err, reason) {
		t.Errorf("IPC caller received %v, want only %v", err, errcode.BACKUP001)
	}
	select {
	case err := <-result:
		if !errors.Is(err, errcode.BACKUP001) || !errors.Is(err, reason) {
			t.Fatalf("local executor lost the preflight cause: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
