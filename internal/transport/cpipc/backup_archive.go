package cpipc

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	BackupArchiveBudget = 18 * time.Minute
	backupArchiveCall   = "/v1/backup-archive/execute"
)

// NewBackupArchiveClient authenticates the transient local root executor.
func NewBackupArchiveClient(path string) (ports.BackupArchiveExecutor, error) {
	if !backupArchivePath(path) || os.Geteuid() <= 0 {
		return nil, ErrConfig
	}
	return func(ctx context.Context, input ports.BackupArchiveRequest) (ports.BackupArchiveResult, error) {
		if !input.Valid() {
			return ports.BackupArchiveResult{}, ErrDenied
		}
		return callWithBudget[ports.BackupArchiveRequest, ports.BackupArchiveResult](ctx, Endpoint{Path: BackupArchiveSocket(path, input.Artifact != (ports.Digest{}))},
			backupArchiveCall, input, BackupArchiveBudget)
	}, nil
}

func BackupArchiveSocket(path string, verify bool) string {
	if verify {
		return path + ".verify"
	}
	return path + ".create"
}

func backupArchivePath(path string) bool {
	return runtime.GOOS == "linux" && filepath.IsAbs(path) && filepath.Clean(path) == path
}

// ServeBackupArchive executes at most one authorized call, with a root-only
// process lifetime and an authenticated worker UID.
func ServeBackupArchive(parent context.Context, path string, workerUID uint32, execute ports.BackupArchiveExecutor) error {
	if !backupArchivePath(path) || os.Geteuid() != 0 || workerUID == 0 || execute == nil ||
		!ownedSocketDirectory(filepath.Dir(path)) {
		return errcode.New(errcode.REQ006, ErrConfig)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return errcode.New(errcode.PLATFORM001, ErrUnavailable)
	}
	defer func() { _ = listener.Close() }()
	if err := os.Chmod(path, 0o660); err != nil {
		return errcode.New(errcode.PLATFORM001, ErrUnavailable)
	}
	stop := context.AfterFunc(parent, func() { _ = listener.Close() })
	defer stop()
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if parent.Err() != nil {
				return parent.Err()
			}
			return ErrUnavailable
		}
		done, err := archiveCall(parent, conn, workerUID, execute)
		if done {
			return err
		}
	}
}

func archiveCall(parent context.Context, conn *net.UnixConn, workerUID uint32, execute ports.BackupArchiveExecutor) (bool, error) {
	defer func() { _ = conn.Close() }()
	if !matchesPeer(conn, workerUID) {
		return false, ErrDenied
	}
	if err := conn.SetReadDeadline(time.Now().Add(callDeadline)); err != nil {
		return false, err
	}
	frame, err := readFrame[request](conn)
	if err != nil || frame.Method != backupArchiveCall {
		return false, ErrDenied
	}
	input, err := decode[ports.BackupArchiveRequest](frame.Body)
	if err != nil || !input.Valid() {
		return false, ErrDenied
	}
	ctx, cancel := context.WithTimeout(parent, BackupArchiveBudget)
	defer cancel()
	if err := bindDeadline(ctx, conn); err != nil {
		return false, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	// Transport loss cancels a running dump or isolated restore.
	go func() {
		var buf [1]byte
		_, _ = conn.Read(buf[:])
		cancel()
	}()
	value, err := procedure(execute)(ctx, frame.Body)
	if errors.Is(err, ErrDenied) {
		_ = writeFrame(conn, reply{Status: "denied"})
		return false, err
	}
	if err != nil {
		if errors.Is(err, errcode.WORK002) || errors.Is(err, errcode.REQ006) ||
			errors.Is(err, errcode.PLATFORM001) || errors.Is(err, errcode.PLATFORM002) {
			// Local setup and I/O failures leave the backup's integrity unverified.
			return true, errors.Join(err, writeFrame(conn, reply{Status: "backup-unverified"}))
		}
		// The wire reply carries only the classification. The local operator can
		// still receive fixed preflight guidance from the original coded error.
		if !errors.Is(err, errcode.BACKUP001) {
			err = errcode.BACKUP001
		}
		return true, errors.Join(err, writeFrame(conn, reply{Status: "backup-failed"}))
	}
	return true, writeFrame(conn, reply{Body: value})
}
