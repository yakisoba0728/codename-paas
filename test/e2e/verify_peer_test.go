//go:build linux && integration

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/codename-dev/codename/internal/cp/worker/supply"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// The API verifies a GitHub delivery's signature at receipt through the worker's verification socket, and the socket
// admits only the worker UID on one side and the API UID on the other. The harness has no worker role running (its
// GitHub poller would take lookup fences), so this peer serves the product's VerifyIngress as the worker UID.

// verifyPeerImage holds the peer: the pinned PostgreSQL image has the C library a cgo-linked test binary needs and
// gosu, which drops root once the socket directory belongs to the worker UID, as the integration suite's verifier does.
const verifyPeerImage = "docker.io/library/postgres:18.7@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"

// verifyPeerCommand runs as root in the peer's container: it hands the socket directory to the worker UID and the
// API's group, then runs the peer as the worker UID.
const verifyPeerCommand = `chown "$1:$2" /verify && exec gosu "$1:$2" /probe -test.run '^TestGitHubVerifyPeer$' -test.timeout=30m`

// verifySocket is the socket inside the peer's container; the harness mounts the socket directory at /verify.
const verifySocket = "/verify/github-verify.sock"

// verifyBinding is a webhook secret version the worker side holds for an organization.
type verifyBinding struct {
	Organization string `json:"organization"`
	Version      string `json:"version"`
	Key          string `json:"key"`
}

// verifyCounts is the peer's report when it stops: signatures that matched, that did not, and lookups that failed.
type verifyCounts struct {
	Valid   int64 `json:"valid"`
	Invalid int64 `json:"invalid"`
	Failed  int64 `json:"failed"`
}

// TestGitHubVerifyPeer is the worker side of webhook ingress verification. It reads the secret bindings from its
// first input line, serves VerifyIngress to the API UID, prints one ready line, and stops when its input closes,
// printing its counts. Its launcher holds the input open while the peer is needed, so the launcher's exit stops it too.
func TestGitHubVerifyPeer(t *testing.T) {
	peer := os.Getenv("CN_E2E_VERIFY_API_UID")
	if peer == "" {
		t.Skip("cross-UID GitHub webhook verification peer")
	}
	uid, err := strconv.ParseUint(peer, 10, 32)
	require(t, err)
	input := bufio.NewReader(os.Stdin)
	line, err := input.ReadBytes('\n')
	require(t, err)
	var bindings []verifyBinding
	err = json.Unmarshal(line, &bindings)
	clear(line)
	require(t, err)
	keys := make(map[[2]string][]byte, len(bindings))
	for _, binding := range bindings {
		keys[[2]string{binding.Organization, binding.Version}] = []byte(binding.Key)
	}
	webhooks := supply.Webhooks{Secret: func(_ context.Context, org, version ports.ID) (secretvalue.Value, error) {
		key, ok := keys[[2]string{org.String(), version.String()}]
		if !ok {
			return secretvalue.Value{}, errors.New("no webhook secret is bound to this organization and version")
		}
		return secretvalue.New(bytes.Clone(key)), nil
	}}
	var valid, invalid, failed atomic.Int64
	verify := func(ctx context.Context, request ports.GitHubVerification) (bool, error) {
		matched, err := webhooks.VerifyIngress(ctx, request)
		switch {
		case err != nil:
			failed.Add(1)
		case matched:
			valid.Add(1)
		default:
			invalid.Add(1)
		}
		return matched, err
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	server, err := cpipc.StartWebhookVerifier(ctx, cpipc.Endpoint{Path: verifySocket, PeerUID: uint32(uid)}, verify)
	require(t, err)
	require(t, json.NewEncoder(os.Stdout).Encode(map[string]bool{"ready": true}))
	_, _ = io.Copy(io.Discard, input)
	cancel()
	require(t, server.Wait())
	if err := os.Remove(verifySocket); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
	// The directory is the peer's; group write lets the harness remove it after the peer exits.
	require(t, os.Chmod("/verify", 0o770))
	require(t, json.NewEncoder(os.Stdout).Encode(verifyCounts{Valid: valid.Load(), Invalid: invalid.Load(), Failed: failed.Load()}))
}

// startVerifyPeer runs TestGitHubVerifyPeer from this test binary as the worker UID with the given bindings and
// returns the socket path for CODENAME_GITHUB_VERIFY_SOCKET. The harness creates the directory with mode 2750 while it
// owns it (a chown keeps a directory's setgid bit); inside the container root hands it to the worker UID and the API's
// group, so the API reaches the socket through the group as it reaches the production worker's. The container is made
// through the Docker API with its input attached, as docker run -i makes it: the bindings go over that input, and
// cleanup closes it, which stops the peer.
func startVerifyPeer(t *testing.T, directory string, uid int, bindings []verifyBinding) string {
	t.Helper()
	binary, err := os.Executable()
	require(t, err)
	require(t, os.Mkdir(directory, 0o750))
	require(t, os.Chmod(directory, 0o2750))
	docker, err := client.New(client.FromEnv)
	require(t, err)
	t.Cleanup(func() { _ = docker.Close() })
	// Cleanup stops the peer after the test's context has ended.
	ctx := context.WithoutCancel(t.Context())
	peer, err := createVerifyPeer(ctx, docker, directory, binary, uid)
	require(t, err)
	t.Cleanup(func() {
		report, err := peer.stop(ctx, true)
		if err != nil {
			t.Errorf("webhook verification peer: %v: %s%s", err, redacted(report), redacted(peer.stderr.String()))
		} else if len(report) > 0 {
			t.Logf("webhook verification peer: %s", bytes.TrimSpace(report))
		}
	})
	encoded, err := json.Marshal(bindings)
	require(t, err)
	line := append(encoded, '\n')
	_, err = peer.attached.Conn.Write(line)
	clear(line)
	clear(encoded)
	require(t, err)
	ready := make(chan error, 1)
	go func() {
		line, err := peer.lines.ReadBytes('\n')
		if err == nil && string(bytes.TrimSpace(line)) != `{"ready":true}` {
			err = errors.New("unexpected first line " + strconv.Quote(redacted(line)))
		}
		ready <- err
	}()
	timer := time.NewTimer(2 * time.Minute)
	defer timer.Stop()
	select {
	case err = <-ready:
	case <-timer.C:
		err = errors.New("no ready line within two minutes")
	}
	if err != nil {
		_, _ = peer.stop(ctx, false)
		t.Fatalf("webhook verification peer did not start: %v: %s", err, redacted(peer.stderr.String()))
	}
	return directory + "/github-verify.sock"
}

// verifyPeer is a started peer container: its attached input, its demultiplexed output and the wait for its removal.
type verifyPeer struct {
	docker   *client.Client
	id       string
	attached client.HijackedResponse
	lines    *bufio.Reader
	output   *io.PipeReader
	copied   chan struct{}
	waited   client.ContainerWaitResult
	// stderr is the container's error output; read it only after copied is closed.
	stderr  bytes.Buffer
	stopped bool
}

// createVerifyPeer creates the container with its input open, attaches to it and starts it. The wait for its removal
// begins before the start, as docker run's does, so the exit cannot be missed.
func createVerifyPeer(ctx context.Context, docker *client.Client, directory, binary string, uid int) (*verifyPeer, error) {
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return nil, err
	}
	labels := map[string]string{}
	if gate := os.Getenv("CODENAME_IR0_GATE_ID"); gate != "" {
		labels["codename.example/ir0-gate"] = gate
	}
	created, err := docker.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: "cn-rcadv-verify-" + hex.EncodeToString(suffix),
		Config: &container.Config{
			Image: verifyPeerImage, Labels: labels, Entrypoint: []string{"/bin/sh"},
			Cmd: []string{"-ec", verifyPeerCommand, "verify-peer", strconv.Itoa(uid), strconv.Itoa(os.Getegid())},
			Env: []string{"CN_E2E_VERIFY_API_UID=" + strconv.Itoa(os.Geteuid())},
			// The input stays open for one attached client and closes when that client closes its side.
			AttachStdin: true, AttachStdout: true, AttachStderr: true, OpenStdin: true, StdinOnce: true,
		},
		HostConfig: &container.HostConfig{
			AutoRemove: true, NetworkMode: "none", Binds: []string{directory + ":/verify", binary + ":/probe:ro"},
			CapDrop: []string{"ALL"}, CapAdd: []string{"CHOWN", "SETUID", "SETGID"}, SecurityOpt: []string{"no-new-privileges"},
		},
	})
	if err != nil {
		return nil, err
	}
	peer := &verifyPeer{docker: docker, id: created.ID, copied: make(chan struct{})}
	attached, err := docker.ContainerAttach(ctx, created.ID, client.ContainerAttachOptions{Stream: true, Stdin: true, Stdout: true, Stderr: true})
	if err != nil {
		_, removed := docker.ContainerRemove(ctx, created.ID, client.ContainerRemoveOptions{Force: true})
		return nil, errors.Join(err, removed)
	}
	peer.attached = attached.HijackedResponse
	peer.waited = docker.ContainerWait(ctx, created.ID, client.ContainerWaitOptions{Condition: container.WaitConditionRemoved})
	output, outputs := io.Pipe()
	peer.output, peer.lines = output, bufio.NewReader(output)
	go func() {
		defer close(peer.copied)
		_, err := stdcopy.StdCopy(outputs, &peer.stderr, peer.attached.Reader)
		outputs.CloseWithError(err)
	}()
	if _, err := docker.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
		_, _ = peer.stop(ctx, false)
		return nil, err
	}
	return peer, nil
}

// stop ends the peer and returns its output after the ready line. A ready peer gets the end of its input, prints its
// counts and must exit 0; any other peer's container is removed. Either way stop returns once the container is gone.
func (peer *verifyPeer) stop(ctx context.Context, ready bool) ([]byte, error) {
	if peer.stopped {
		return nil, nil
	}
	peer.stopped = true
	var report []byte
	var err error
	if ready {
		err = peer.attached.CloseWrite()
		report, _ = io.ReadAll(peer.lines)
	} else {
		_, err = peer.docker.ContainerRemove(ctx, peer.id, client.ContainerRemoveOptions{Force: true})
		_ = peer.output.Close()
	}
	<-peer.copied
	peer.attached.Close()
	select {
	case result := <-peer.waited.Result:
		switch {
		case !ready:
		case result.Error != nil:
			err = errors.Join(err, errors.New(result.Error.Message))
		case result.StatusCode != 0:
			err = errors.Join(err, fmt.Errorf("peer exited with status %d", result.StatusCode))
		}
	case waitErr := <-peer.waited.Error:
		err = errors.Join(err, waitErr)
	}
	return report, err
}
