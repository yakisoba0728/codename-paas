//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/cp/worker/supply"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func startWebhookVerifyPeer(t *testing.T, workerUID int, org, version work.ID, key string) string {
	t.Helper()
	// The verifier owns its bind mount. Keep the parent directory owned by this test.
	directory := filepath.Join(testkit.ShortUnixSocketDir(t), "verify")
	require(t, os.Mkdir(directory, 0o700))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	container, err := execargv.StartFixtureWebhookVerifier(ctx, directory, workerUID, org.String(), version.String(), key)
	require(t, err)
	t.Cleanup(func() {
		stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		require(t, execargv.StopFixtureWebhookVerifier(stop, container))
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
	ctx, cancel := signal.NotifyContext(t.Context(), testkit.TerminationSignal, os.Interrupt)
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
