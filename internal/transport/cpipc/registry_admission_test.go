//go:build linux

package cpipc

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports"
)

func TestRegistryAdmissionReservesKeySlotAndIsolatesOrgs(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	path := filepath.Join(t.TempDir(), "ipc.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	endpoint := Endpoint{Path: path, PeerUID: uint32(os.Geteuid())}
	started := make(chan struct{})
	server := &Server{done: make(chan struct{})}
	handlers := registryInspectionHandlers(func(ctx context.Context, _ ports.RegistryInspection) ([]string, error) {
		select {
		case started <- struct{}{}:
		case <-ctx.Done():
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}, func(context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		return map[ports.SecretPurpose]ports.SecretKeyIDs{"runtime": {Active: "expected"}}, nil
	})
	go server.run(ctx, listener, endpoint.PeerUID, handlers, true)
	defer func() {
		cancel()
		if err := server.Wait(); err != nil {
			t.Error(err)
		}
	}()
	inspect := func(in ports.RegistryInspection) error {
		_, err := call[ports.RegistryInspection, []string](ctx, endpoint, inspectRegistry, in)
		return err
	}
	for i := range maxCalls {
		in := registryInspectionFixture()
		in.Scope.OrganizationID[15] = byte(20 + i/registryCallsPerOrg)
		go func() { _ = inspect(in) }()
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("registry inspection was not admitted")
		}
		if i == registryCallsPerOrg-1 {
			if err := inspect(in); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("organization limit: %v", err)
			}
		}
	}
	keys, err := call[struct{}, map[ports.SecretPurpose]ports.SecretKeyIDs](ctx, endpoint, readSecretKeys, struct{}{})
	if err != nil || keys["runtime"].Active != "expected" {
		t.Fatalf("key lookup during %d in-flight inspections: %v", maxCalls, err)
	}
	if err := inspect(registryInspectionFixture()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("global registry limit: %v", err)
	}
}

func TestBindSocketReclaimsOnlyStaleSockets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.sock")
	listener, err := bindSocket(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	assertBindRejected(t, path)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := bindSocket(t.Context(), path)
	if err != nil {
		t.Fatalf("stale socket blocked restart: %v", err)
	}
	if err := replacement.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertBindRejected(t, path)
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Size() != int64(len("preserve")) {
		t.Fatalf("non-socket entry was changed: %v", err)
	}
}

func assertBindRejected(t *testing.T, path string) {
	t.Helper()
	if listener, err := bindSocket(t.Context(), path); err == nil {
		_ = listener.Close()
		t.Fatal("existing entry was replaced")
	}
}
