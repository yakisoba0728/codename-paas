//go:build linux && integration

package docker_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestR2ReturnedTunnelEdgeRestartsWithoutItsOldKey(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R2_PRODUCT") != "1" {
		t.Skip("CODENAME_TEST_R2_PRODUCT=1")
	}
	root := buildR2Binaries(t, "../../../cmd/codename-server", "../../../cmd/codename-agent")
	f := r2Setup(t, t.Context(), root, work.Digest{1})
	peer := f.seededPeer()
	agent, org := r2ID(peer.agent), r2ID(r2Org)
	const server = "00000000-0000-4000-8000-0000000000a4"
	const group = "00000000-0000-4000-8000-0000000000e3"
	const seal = "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f"
	f.sql("UPDATE servers SET roles='{edge}' WHERE id=$1", server)
	public := must(hex.DecodeString(seal))
	f.sql("UPDATE agents SET approved_roles='{edge}', delivery_public_key=$2 WHERE id=$1", peer.agent, public)
	keyID := sha256.Sum256(public)
	f.sql("UPDATE agent_sealing_keys SET public_key=$2,key_id=$3 WHERE agent_id=$1", peer.agent, public, keyID[:])

	f.mkdir("routes", 0o700)
	f.mkdir("state", 0o700)
	f.mkdir("tunnel-routes", 0o700)
	f.mkdir("old-keys", 0o700)
	f.write("old-keys/sealing.key", []byte("AGE-SECRET-KEY-1QQQSYQCYQ5RQWZQFPG9SCRGWPUGPZYSNZS23V9CCRYDPK8QARC0SWRYDWG"), 0o600)
	oldKey := filepath.Join(root, "old-keys", "sealing.key")
	signingKey := ed25519.NewKeyFromSeed(f.signSeed[:]).Public().(ed25519.PublicKey)
	nodeKeyID := sha256.Sum256(f.nodeKey.Public().(ed25519.PublicKey))
	runtime := r2Config{
		"role": "edge", "runtime": "docker", "installationId": r2Installation, "targetId": r2Target, "agentId": peer.agent,
		"journalPath": peer.journal, "session": r2Config{
			"organizationId": r2Org, "enrollmentGeneration": peer.enrollment, "trustGeneration": 1, "version": "0.3.0",
			"certificateFile": peer.certificate, "keyFile": peer.key, "rootFile": filepath.Join(root, "ca.pem"),
			"rootFingerprint": f.caDigest.String(), "cpKeyId": "work-test", "cpPublicKey": hex.EncodeToString(signingKey),
			"keyId": hex.EncodeToString(nodeKeyID[:]), "enrollmentAddress": "https://" + f.enrollment,
			"returnDirectory": filepath.Join(root, "state"),
		},
		"edge": r2Config{
			"peers": []string{"10.0.0.2:8080"}, "directory": filepath.Join(root, "routes"),
			"listener": "127.0.0.1:8000", "entryPoint": "web",
			"tunnel": r2Config{"directory": filepath.Join(root, "tunnel-routes"), "listener": "127.0.0.1:8001", "entryPoint": "tunnel", "traefikApi": "127.0.0.1:8081"},
			"connector": r2Config{"groupId": group, "serverId": server, "network": "codename-edge",
				"tokenDirectory": filepath.Join(root, "tokens"), "sealingKeyFile": oldKey, "sealingPublicKey": seal},
		},
	}
	f.replaceCertificate(-time.Minute, 23*time.Hour)
	f.startRoles()
	stop := f.runAgent("", runtime, filepath.Join(root, "edge-first.log"))
	f.waitSession("tunnel edge starts with its provisioned key", agent, 2)
	stop()

	f.expireCertificate()
	human := f.restApprover(7)
	stop = f.runAgent("", runtime, filepath.Join(root, "edge-return.log"))
	request := f.returnRequest(filepath.Join(root, "state"), agent)
	intent := trust.EnrollmentApprovalDigest(request.id, org, request.csr, work.ID{})
	bearer, proof := human.stepUp(r2Org, request.id, intent)
	if status, code := human.approve(bearer, proof, request.id, request.csr, human.generation(request.id), work.ID{}); status != http.StatusOK {
		t.Fatalf("edge return approval returned %d %s", status, code)
	}
	f.waitSession("returned tunnel edge starts on generation 3", agent, 3)
	f.assertReturned(&r2EnrollingNode{dir: root}, agent, request, intent, f.peerFingerprint(peer), 3)
	stop()

	if _, err := os.Lstat(oldKey); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the agent did not remove its previous sealing key: %v", err)
	}
	var stoppedAt time.Time
	f.query("SELECT clock_timestamp()", &stoppedAt)
	f.runAgent("", runtime, filepath.Join(root, "edge-restart.log"))
	f.wait("tunnel edge opens a fresh generation 3 session with the old key removed", func() bool {
		var connected bool
		f.query(`SELECT EXISTS (SELECT FROM agent_progress_checkpoints
WHERE agent_id=$1 AND enrollment_generation=3 AND observed_at>$2)`, &connected, agent.String(), stoppedAt)
		return connected
	})
}
