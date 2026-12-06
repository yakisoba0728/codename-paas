//go:build linux && deploy && integration

package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/update"
)

const (
	runtimeSecretAgentInstalled = "v0.1.0"
	runtimeSecretAgentCandidate = "v0.1.1"
)

// This fixture verifies a local signature over the candidate's version and
// bytes, then uses the product updater with the enrolled node's real state.
// update.Repository's TUF and Sigstore checks are covered by the release tests.
type runtimeSecretRelease struct {
	binary, signature []byte
	public            ed25519.PublicKey
}

func (r runtimeSecretRelease) Latest() update.Release {
	return update.Release{Version: runtimeSecretAgentCandidate}
}

func (runtimeSecretRelease) CanRevert() bool { return false }

func (r runtimeSecretRelease) Digest(version string) ([sha256.Size]byte, error) {
	if version != runtimeSecretAgentCandidate {
		return [sha256.Size]byte{}, update.ErrPolicy
	}
	return sha256.Sum256(r.binary), nil
}

func (r runtimeSecretRelease) Download(_ context.Context, version string, pin *update.Pin) ([]byte, error) {
	digest, err := r.Digest(version)
	if err != nil || (pin != nil && (pin.Version != version || !bytes.Equal(pin.BinarySHA256, digest[:]))) ||
		!ed25519.Verify(r.public, runtimeSecretUpgradeMessage(version, digest), r.signature) {
		return nil, update.ErrPolicy
	}
	return bytes.Clone(r.binary), nil
}

func runtimeSecretUpgradeMessage(version string, digest [sha256.Size]byte) []byte {
	return append([]byte("codename/e2e-runtime-secret-agent-upgrade/v1\x00"+version+"\x00"), digest[:]...)
}

func (r *deployTenant) upgradeRuntimeSecretAgent(t *testing.T) {
	t.Helper()
	node := r.node
	dir := t.TempDir()
	require(t, os.Chmod(dir, 0o755))
	active := filepath.Join(dir, "codename-agent")
	before, err := update.ReadFile(r.stack.binary("codename-agent"), 128<<20)
	require(t, err)
	require(t, update.WriteFile(active, before, 0o755))
	candidatePath := filepath.Join(dir, "candidate")
	out, err := execargv.RunProductFixtureGo(t.Context(), "build", "-trimpath", "-ldflags=-buildid=codename-e2e10-candidate",
		"-o", candidatePath, "../../cmd/codename-agent")
	if err != nil {
		t.Fatalf("서명 후보 에이전트를 빌드할 수 없습니다: %s: %s", redacted(err.Error()), redacted(out))
	}
	require(t, os.Chmod(candidatePath, 0o755))
	candidate, err := update.ReadFile(candidatePath, 128<<20)
	require(t, err)
	digest := sha256.Sum256(candidate)
	if digest == sha256.Sum256(before) {
		t.Fatal("업그레이드 후보 바이너리와 기존 바이너리의 digest가 같습니다")
	}
	public, private, err := ed25519.GenerateKey(nil)
	require(t, err)
	release := runtimeSecretRelease{binary: candidate, public: public,
		signature: ed25519.Sign(private, runtimeSecretUpgradeMessage(runtimeSecretAgentCandidate, digest))}
	clear(private)
	oldSession := node.sessionID(t)
	config := marshalDeploy(t, node.workloadConfig(t))
	env := append(node.sessionEnvironment(), "CODENAME_AGENT_RUNTIME_CONFIG_JSON="+string(config))
	upgrader := executor.AgentUpgrade{
		Open: func(context.Context) (executor.AgentRelease, error) { return release, nil },
		ReadActive: func() ([sha256.Size]byte, error) {
			raw, err := update.ReadFile(active, 128<<20)
			return sha256.Sum256(raw), err
		},
		Install: func(raw []byte) error { return update.WriteFile(active, raw, 0o755) },
		Health: func(ctx context.Context) error {
			node.session.stop()
			node.session = r.stack.startAgent(t, node.name+" upgraded session", func(output io.Writer) (*os.Process, func() error, error) {
				return execargv.StartProductFixtureAgent(ctx, active, "https://"+r.stack.gateway(), env, output)
			})
			node.session.until(t, "업그레이드한 에이전트의 새 게이트웨이 세션", func() bool {
				session := node.sessionID(t)
				return session != "" && session != oldSession
			})
			return nil
		},
	}
	require(t, upgrader.Apply(t.Context(), runtimeSecretAgentInstalled, &update.Pin{Version: runtimeSecretAgentCandidate, BinarySHA256: digest[:]}))
	got, err := upgrader.ReadActive()
	require(t, err)
	if got != digest {
		t.Fatal("실행 중인 에이전트 후보의 digest가 서명된 파일과 일치하지 않습니다")
	}
}
