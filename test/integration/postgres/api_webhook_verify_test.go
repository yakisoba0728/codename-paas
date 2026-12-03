//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/cp/worker/supply"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func startWebhookVerifyPeer(t *testing.T, workerUID int, org, version work.ID, key string) string {
	t.Helper()
	directory := t.TempDir()
	binary, err := os.Executable()
	require(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	args := []string{"run", "--detach", "--rm", "--pull=never", "--network=none",
		"--env", "CN_R4D_VERIFY_API_UID=" + strconv.Itoa(os.Geteuid()),
		"--env", "CN_R4D_VERIFY_ORG=" + org.String(), "--env", "CN_R4D_VERIFY_VERSION=" + version.String(),
		"--env", "CN_R4D_VERIFY_KEY=" + key, "--volume", directory + ":/verify", "--volume", binary + ":/probe:ro",
		"--entrypoint", "/bin/sh", webhookPeerImage, "-ec",
		`chown "$1:$2" /verify; chmod 2750 /verify; exec gosu "$1:$2" /probe -test.run '^TestGitHubWebhookVerifyPeer$'`,
		"fixture", strconv.Itoa(workerUID), strconv.Itoa(os.Getegid())}
	output, err := exec.CommandContext(ctx, "docker", args...).Output()
	require(t, err)
	container := strings.TrimSpace(string(output))
	t.Cleanup(func() {
		stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		require(t, exec.CommandContext(stop, "docker", "stop", "--signal=SIGTERM", container).Run())
	})
	path := filepath.Join(directory, "github-verify.sock")
	for {
		if info, err := os.Stat(path); err == nil && info.Mode()&os.ModeSocket != 0 {
			return path
		}
		select {
		case <-ctx.Done():
			t.Fatal("worker webhook verifier socket did not become ready")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func TestGitHubWebhookVerifyPeer(t *testing.T) {
	value := os.Getenv("CN_R4D_VERIFY_API_UID")
	if value == "" {
		t.Skip("requires the isolated worker verifier fixture")
	}
	defer func() {
		_ = os.Remove("/verify/github-verify.sock")
		_ = os.Chmod("/verify", 0o770)
	}()
	peer, err := strconv.ParseUint(value, 10, 32)
	require(t, err)
	ctx, cancel := signal.NotifyContext(t.Context(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	webhooks := supply.Webhooks{Secret: func(_ context.Context, org, version ports.ID) (secretvalue.Value, error) {
		if org.String() != os.Getenv("CN_R4D_VERIFY_ORG") || version.String() != os.Getenv("CN_R4D_VERIFY_VERSION") {
			return secretvalue.Value{}, errors.New("unexpected webhook secret binding")
		}
		return secretvalue.New([]byte(os.Getenv("CN_R4D_VERIFY_KEY"))), nil
	}}
	server, err := cpipc.StartWebhookVerifier(ctx, cpipc.Endpoint{Path: "/verify/github-verify.sock", PeerUID: uint32(peer)},
		cpipc.WebhookVerifier(webhooks.VerifyIngress))
	require(t, err)
	require(t, server.Wait())
}
