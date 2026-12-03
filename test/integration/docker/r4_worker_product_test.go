//go:build integration

package docker_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
)

func TestR4ProductWorkerRegistersPeriodicJobs(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R4_WORKER") != "1" {
		t.Skip("CODENAME_TEST_R4_WORKER=1")
	}
	root := must(os.MkdirTemp("", "cn-r4-worker-product-"))
	t.Cleanup(func() { check(t, os.RemoveAll(root)) })
	check(t, os.Chmod(root, 0o755))
	build := exec.CommandContext(t.Context(), "go", "build", "-o", root, "../../../cmd/codename-server")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	runR2Build(t, build)
	f := r2Setup(t, t.Context(), root, work.Digest{0x51})
	f.seedR4ProductRelease()

	key := must(rsa.GenerateKey(rand.Reader, 2048))
	f.write("github.pem", r2PEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)), 0o400)
	f.write("registry.token", []byte(rand.Text()), 0o400)
	f.docker("run", "--rm", "--network", "none", "-v", root+":/lab", "--entrypoint", "/bin/chown",
		roleImage, "21001", "/lab/github.pem", "/lab/registry.token")
	f.startRolesWithWorker(r2Config{
		"ReleaseRollouts": true,
		"GitHub": r2Config{
			"Organization": r2Org, "AppID": "1", "PrivateKeyVersion": "00000000-0000-4000-8000-0000000000fb",
			"PrivateKeyFile": "/github.pem", "Intake": r2Endpoint("/sockets/supply.sock", 21003),
		},
		"RegistryGC": r2Config{"Organization": r2Org, "Registry": "00000000-0000-4000-8000-0000000000e1",
			"Origin": "https://example.invalid", "Repository": fixtureRepo, "CredentialFile": "/registry.token"},
	}, []string{"-v", root + "/github.pem:/github.pem:ro", "-v", root + "/registry.token:/registry.token:ro"})

	f.publish()
	f.wait("signer signature and worker proposal", func() bool {
		var signed int
		f.query("SELECT count(*) FROM signed_envelopes", &signed)
		return signed == 1
	})
	var checkpoints int
	f.query("SELECT count(*) FROM domain_events WHERE event_type='example.codename.release.checkpoint'", &checkpoints)
	if checkpoints < 2 {
		t.Fatalf("release worker did not start and persist its initial command: checkpoints=%d", checkpoints)
	}
	f.assertR4PeriodicJobs()
}

func (f *r2Fixture) seedR4ProductRelease() {
	f.t.Helper()
	const release = "00000000-0000-4000-8000-0000000000fa"
	f.sql(`INSERT INTO releases(org_id, project_id, environment_id, application_id, id, revision_id, phase)
SELECT org_id, project_id, environment_id, application_id, $1, id, 'Pending'
FROM revisions WHERE origin_operation_id=$2`, release, r2Operation)
	f.sql(`INSERT INTO release_placements(org_id, project_id, environment_id, application_id, release_id, placement_id)
SELECT org_id, project_id, environment_id, application_id, $1, id FROM placements WHERE application_id=$2`, release, r2App)
	f.sql("UPDATE operations SET release_id=$1 WHERE id=$2", release, r2Operation)
}

func (f *r2Fixture) assertR4PeriodicJobs() {
	f.t.Helper()
	ids := make(map[string]int64)
	for _, kind := range []string{"webhook.process", "github.poll", "registry.collect", "webhook.retention"} {
		var id int64
		f.query(`INSERT INTO codename_queue.river_job (kind, args, queue, max_attempts, state, scheduled_at)
VALUES ($1,'{}'::jsonb,'default',1,'available',now()) RETURNING id`, &id, kind)
		ids[kind] = id
	}
	f.wait("four R4 periodic jobs completed", func() bool {
		completed := 0
		for kind, id := range ids {
			var result string
			f.query(`SELECT state::text || ':' || errors::text FROM codename_queue.river_job WHERE id=$1`, &result, id)
			if strings.HasPrefix(result, "discarded:") || strings.Contains(result, "job kind is not registered") {
				f.t.Fatalf("R4 job %s failed: %s", kind, result)
			}
			if result == "completed:{}" {
				completed++
			}
		}
		return completed == len(ids)
	})
}
