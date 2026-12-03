//go:build linux

// Package cpipc carries authenticated requests between local control-plane roles.
package cpipc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	materialLimit   = 192 * 1024
	exchangeTimeout = 10 * time.Second
)

type materialRequest struct {
	Step   ports.ApprovedStepRef
	Sealed ports.SealedValue
}

type materialReply struct {
	Version ports.SecretVersionRef
	Code    errcode.Code
}

type UnconfirmedAcceptance struct{}

func (UnconfirmedAcceptance) Error() string        { return "provider material acceptance unconfirmed" }
func (UnconfirmedAcceptance) OutcomeUnknown() bool { return true }

type MaterialClient struct {
	Socket string
	APIUID uint32
}

var _ ports.ProviderMaterialIntake = MaterialClient{}

func (c MaterialClient) AcceptIssued(ctx context.Context, step ports.ApprovedStepRef, material ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
	if c.APIUID == 0 || !validSocket(c.Socket) {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return ports.SecretVersionRef{}, UnconfirmedAcceptance{}
	}
	conn := raw.(*net.UnixConn)
	defer func() { _ = conn.Close() }()
	if !matchesPeer(conn, c.APIUID) {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	return exchange(ctx, conn, materialRequest{Step: step, Sealed: material.Sealed}, material.Version)
}

func exchange(ctx context.Context, conn *net.UnixConn, request materialRequest, expected ports.SecretVersionRef) (ports.SecretVersionRef, error) {
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var reply materialReply
	if json.NewEncoder(conn).Encode(request) != nil || conn.CloseWrite() != nil ||
		decodeMessage(conn, &reply, 4096) != nil {
		return ports.SecretVersionRef{}, UnconfirmedAcceptance{}
	}
	if reply.Code == errcode.SECRET001 {
		return ports.SecretVersionRef{}, reply.Code
	}
	if reply.Code != "" || reply.Version != expected {
		return ports.SecretVersionRef{}, UnconfirmedAcceptance{}
	}
	return reply.Version, nil
}

// ListenMaterial uses a dedicated socket in an API-owned directory. The
// installation grants the worker group access to the socket directory.
func ListenMaterial(path string, workerUID uint32) (*net.UnixListener, error) {
	if workerUID == 0 || int64(workerUID) == int64(os.Geteuid()) || !validSocket(path) || !ownedDirectory(filepath.Dir(path)) {
		return nil, errcode.REQ006
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return listener, nil
}

func ServeMaterial(ctx context.Context, listener *net.UnixListener, workerUID uint32, intake ports.ProviderMaterialIntake) error {
	if listener == nil || workerUID == 0 || int64(workerUID) == int64(os.Geteuid()) || intake == nil {
		return errcode.REQ006
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if matchesPeer(conn, workerUID) {
			handleMaterial(ctx, conn, intake)
		}
		_ = conn.Close()
	}
}

func handleMaterial(ctx context.Context, conn *net.UnixConn, intake ports.ProviderMaterialIntake) {
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var request materialRequest
	if err := decodeMessage(conn, &request, materialLimit); err != nil {
		return
	}
	version, err := intake.AcceptIssued(ctx, request.Step, ports.SealedProviderMaterial{Sealed: request.Sealed})
	reply := materialReply{Version: version}
	if err != nil {
		reply = materialReply{Code: errcode.SECRET001}
		if !errors.Is(err, errcode.SECRET001) {
			reply.Code = errcode.PLATFORM001
		}
	}
	_ = json.NewEncoder(conn).Encode(reply)
}

func decodeMessage(r io.Reader, dst any, limit int64) error {
	reader := &io.LimitedReader{R: r, N: limit + 1}
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF || reader.N == 0 {
		return errcode.REQ006
	}
	return nil
}

func validSocket(path string) bool {
	return filepath.IsAbs(path) && path == filepath.Clean(path)
}

func ownedDirectory(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(stat.Uid) == int64(os.Geteuid())
}

func matchesPeer(conn *net.UnixConn, uid uint32) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var matches bool
	err = raw.Control(func(fd uintptr) {
		peer, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		matches = err == nil && peer.Uid == uid
	})
	return err == nil && matches
}
