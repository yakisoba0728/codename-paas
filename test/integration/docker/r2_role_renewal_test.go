//go:build linux && integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	agent "github.com/codename-dev/codename/internal/agent/bootstrap"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestR2NonWorkloadSessionCertificateRenewal(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R2_PRODUCT") != "1" {
		t.Skip("CODENAME_TEST_R2_PRODUCT=1")
	}
	root := buildR2Binaries(t, "../../../cmd/codename-server", "../../../cmd/codename-agent")
	f := r2Setup(t, t.Context(), root, work.Digest{1})
	f.startRoles()
	peer := f.seededPeer()
	public := ed25519.NewKeyFromSeed(f.signSeed[:]).Public().(ed25519.PublicKey)
	nodeKeyID := sha256.Sum256(f.nodeKey.Public().(ed25519.PublicKey))
	nodeKey := hex.EncodeToString(nodeKeyID[:])
	ca := filepath.Join(root, "ca.pem")
	for _, path := range []string{"routes", "tunnel", "artifacts"} {
		f.mkdir(path, 0o700)
	}

	t.Run("builder runtime", func(t *testing.T) {
		f.sql("UPDATE agents SET approved_roles='{builder}' WHERE id=$1", peer.agent)
		f.replacePeerCertificate(peer, -2*time.Hour, time.Hour)
		old := f.peerFingerprint(peer)
		f.write("seal.key", []byte("AGE-SECRET-KEY-1QQQSYQCYQ5RQWZQFPG9SCRGWPUGPZYSNZS23V9CCRYDPK8QARC0SWRYDWG"), 0o600)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		components, err := agent.OpenRuntimeSession(ctx, agent.RuntimeConfig{
			Role: work.RoleBuilder, Installation: r2ID(r2Installation), JournalPath: peer.journal,
			Target:       work.TargetRef{Kind: work.RuntimeDocker, TargetID: r2ID(r2Target), AgentID: r2ID(peer.agent)},
			DockerSocket: filepath.Join(root, "builder.sock"),
			Builder: &agent.BuilderRuntimeConfig{DockerPath: "/usr/bin/docker", ArtifactDir: filepath.Join(root, "artifacts"),
				SealingKeyFile: filepath.Join(root, "seal.key"), SealingPublicKey: "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f",
				Egress: buildkit.EgressConfig{DNS: netip.MustParseAddr("1.1.1.1"), Protected: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}},
		}, agent.RuntimeSession{
			Organization: r2ID(r2Org), EnrollmentGeneration: peer.enrollment, TrustGeneration: 1, CertificateFile: peer.certificate,
			KeyFile: peer.key, RootFile: ca, RootFingerprint: f.caDigest.String(), CPKeyID: "work-test",
			CPPublicKey: hex.EncodeToString(public), KeyID: nodeKey, Version: "0.1.0",
		})
		check(t, err)
		done := make(chan error, 1)
		go func() { done <- components.Serve(ctx, "https://"+f.gateway) }()
		defer func() {
			cancel()
			<-done
			check(t, components.Close())
		}()
		f.waitForCertificateActivation(peer, old)
	})

	t.Run("edge session file", func(t *testing.T) {
		f.sql("UPDATE agents SET approved_roles='{edge}' WHERE id=$1", peer.agent)
		f.renewPeerCertificate(peer, -2*time.Hour, time.Hour)
		old := f.peerFingerprint(peer)
		version := agentwire.EdgeRouteRequirement().Version
		session := r2Config{
			"installationId": r2Installation, "organizationId": r2Org, "agentId": peer.agent, "targetId": r2Target,
			"enrollmentGeneration": peer.enrollment, "trustGeneration": 1, "agentVersion": version,
			"certificateFile": peer.certificate, "privateKeyFile": peer.key, "gatewayCAFile": ca,
			"gatewayCAFingerprint": f.caDigest.String(), "nodeKeyId": nodeKey, "workKeyId": "work-test",
			"workPublicKey": hex.EncodeToString(public),
		}
		f.write("edge.json", must(json.Marshal(session)), 0o600)
		runtime := r2Config{
			"role": "edge", "runtime": "docker", "installationId": r2Installation, "targetId": r2Target,
			"agentId": peer.agent, "journalPath": peer.journal,
			"edge": r2Config{"peers": []string{"10.0.0.2:8080"}, "directory": filepath.Join(root, "routes"),
				"listener": "127.0.0.1:8000", "entryPoint": "web",
				"tunnel": r2Config{"directory": filepath.Join(root, "tunnel"), "listener": "127.0.0.1:8001",
					"entryPoint": "tunnel", "traefikApi": "127.0.0.1:8081"}},
		}
		stop := f.runAgent("", runtime, filepath.Join(root, "edge-renewal.log"),
			"CODENAME_AGENT_EDGE_SESSION_FILE="+filepath.Join(root, "edge.json"))
		defer stop()
		f.waitForCertificateActivation(peer, old)
	})
}

func (f *r2Fixture) waitForCertificateActivation(peer r2Peer, previous work.Digest) {
	f.t.Helper()
	f.wait("the next mTLS session activates the renewed certificate", func() bool { return f.certificateActivated(peer, previous) })
}

func (f *r2Fixture) certificateActivated(peer r2Peer, previous work.Digest) bool {
	f.t.Helper()
	if f.peerFingerprint(peer) == previous {
		return false
	}
	leaf := must(tls.LoadX509KeyPair(peer.certificate, peer.key)).Leaf
	var activated bool
	f.query(`SELECT EXISTS (SELECT FROM agent_certificates
WHERE agent_id=$1 AND enrollment_generation=$2 AND trust_generation=1 AND serial=$3 AND activated_at IS NOT NULL)`,
		&activated, peer.agent, peer.enrollment, leaf.SerialNumber.Bytes())
	return activated
}
