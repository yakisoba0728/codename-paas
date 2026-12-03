//go:build linux

package cpipc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/platform/lifecycle"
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
	loaded := func(context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		return map[ports.SecretPurpose]ports.SecretKeyIDs{"runtime": {Active: "expected"}}, nil
	}
	handlers := registryInspectionHandlers(func(ctx context.Context, _ ports.RegistryInspection) ([]string, error) {
		select {
		case started <- struct{}{}:
		case <-ctx.Done():
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}, loaded, loaded)
	server := lifecycle.Start(func() error {
		return serveConnections(ctx, listener, endpoint.PeerUID, handlers, maxBody, true)
	})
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

func TestSecretKeyReadsWaitForSlotAndReportAPIAdoption(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var hold atomic.Bool
		loaded := func(context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
			if hold.Load() {
				<-release
			}
			return map[ports.SecretPurpose]ports.SecretKeyIDs{"runtime": {Active: "new", Retired: []string{"old"}}}, nil
		}
		read := registryInspectionHandlers(nil, loaded, loaded)[readSecretKeys]
		confirmed := func(ctx context.Context, body string) (bool, error) {
			out, err := read(ctx, json.RawMessage(body))
			if err != nil {
				return false, err
			}
			var ids map[ports.SecretPurpose]ports.SecretKeyIDs
			err = json.Unmarshal(out, &ids)
			return ids["runtime"].APIConfirmed, err
		}
		for _, step := range []struct {
			body string
			want bool
		}{{`{}`, false}, {`{"api_key_ids":{"runtime":"old"}}`, false}, {`{"api_key_ids":{"runtime":"new"}}`, true}, {`{}`, true}, {`{"api_key_ids":{}}`, false}} {
			if got, err := confirmed(t.Context(), step.body); err != nil || got != step.want {
				t.Fatalf("%s: API adoption %v, %v", step.body, got, err)
			}
		}
		hold.Store(true)
		go func() { _, _ = confirmed(t.Context(), `{}`) }()
		synctest.Wait()
		hold.Store(false)
		ctx, cancel := context.WithTimeout(t.Context(), callDeadline)
		defer cancel()
		if _, err := confirmed(ctx, `{}`); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("key read outlived its deadline: %v", err)
		}
		waiting := make(chan error, 1)
		go func() {
			_, err := confirmed(t.Context(), `{}`)
			waiting <- err
		}()
		synctest.Wait()
		close(release)
		if err := <-waiting; err != nil {
			t.Fatalf("concurrent key read failed instead of waiting: %v", err)
		}
	})
}

func TestSecretKeyReadsDoNotReload(t *testing.T) {
	var reads, reloads int
	ids := func(count *int) SecretKeyReader {
		return func(context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
			*count++
			return map[ports.SecretPurpose]ports.SecretKeyIDs{"runtime": {Active: "new"}}, nil
		}
	}
	handlers := registryInspectionHandlers(nil, ids(&reads), ids(&reloads))
	for _, method := range []string{readSecretKeys, readSecretKeys, reloadSecretKeys} {
		if _, err := handlers[method](t.Context(), json.RawMessage(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	if reads != 2 || reloads != 1 {
		t.Fatalf("%d reads and %d reloads served three key requests", reads, reloads)
	}
	// Reads that carry no API key IDs leave the recorded IDs alone; an empty set clears them.
	for _, request := range []struct {
		in   secretKeyRequest
		body string
	}{{secretKeyRequest{}, `{}`}, {secretKeyRequest{APIKeyIDs: map[ports.SecretPurpose]string{}}, `{"api_key_ids":{}}`}} {
		if encoded, err := json.Marshal(request.in); err != nil || string(encoded) != request.body {
			t.Fatalf("key request encoded as %s, %v", encoded, err)
		}
	}
}

func TestListenRequiresPrivateSocketDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("role endpoints reject root")
	}
	parent := t.TempDir()
	dir := filepath.Join(parent, "ipc")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(parent, 0o700) }()
	endpoint := Endpoint{Path: filepath.Join(dir, "worker.sock"), PeerUID: uint32(os.Geteuid() + 1)}
	listen := func(parentMode, mode os.FileMode) error {
		if err := errors.Join(os.Chmod(parent, parentMode), os.Chmod(dir, mode)); err != nil {
			t.Fatal(err)
		}
		listener, err := endpoint.listen(t.Context())
		if err == nil {
			_ = listener.Close()
		}
		return err
	}
	for _, mode := range []os.FileMode{0o700, 0o750, 0o750 | os.ModeSetgid} {
		if err := listen(0o700, mode); err != nil {
			t.Fatalf("private socket directory %v rejected: %v", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o770, 0o751, 0o705} {
		if err := listen(0o700, mode); !errors.Is(err, ErrConfig) {
			t.Fatalf("socket directory %v accepted: %v", mode, err)
		}
	}
	if err := listen(0o777, 0o750); !errors.Is(err, ErrConfig) {
		t.Fatalf("socket under a writable parent accepted: %v", err)
	}
	if err := listen(0o777|os.ModeSticky, 0o750); err != nil {
		t.Fatalf("socket under a sticky parent rejected: %v", err)
	}
}
