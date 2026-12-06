//go:build linux && deploy && integration

package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
)

func TestE2E06(t *testing.T) {
	git, app, op := deployApprovedGit(t)
	builderImage := git.builderImageEvidence(t, app, op)
	git.checkBuilderAdvisories(t, app, op)

	s := git.fullStack
	origin := git.peers.registryOrigin()
	credential := []byte(r6RegistryUser + ":" + git.peers.registryPassword)
	defer clear(credential)
	s.canary("registry GC credential", credential)
	const authFile = "registry-gc-auth"
	s.write(authFile, credential, 0o400)
	s.own(workerUID, authFile)
	s.roleOptions["worker"] = append(s.roleOptions["worker"], "-v", filepath.Join(s.dir, authFile)+":/"+authFile+":ro")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	defer clear(key)
	s.configureDeployIntake(t, []deployRegistryTrust{{parseID(t, s.org), git.registry, 1, pub}}, map[string]any{
		"RegistryGC": map[string]any{"Organization": s.org, "Registry": git.registry, "Origin": origin,
			"Repository": r6RegistryRepo, "CredentialFile": "/" + authFile},
	})
	r := &deployTenant{stack: s, owner: caller{"owner", s.owner.session, s.api}, repository: r6RegistryRepo,
		registry: git.registry, registryEndpoint: origin, registryAuth: credential, environment: git.environment,
		group: git.group.String(), node: git.workload}
	s.applyDeclaration(t, r.environment, "Application", "collect-app", r.appSpec())
	r.application = s.namedUID(t, r.environment+"/applications", "collect-app").String()
	live := *r
	s.applyDeclaration(t, live.environment, "Application", "retain-app", live.appSpec())
	live.application = s.namedUID(t, live.environment+"/applications", "retain-app").String()
	previous := live.installRoleImage(t, "previous", key)
	current := live.installRoleImage(t, "current", key)
	inFlight := live.installRoleImage(t, "in-flight", key)
	for _, digest := range []string{previous, current} {
		operation := live.releaseImage(t, digest)
		s.waitProductOperation(t, operation.Metadata.Uid, server.OperationPhaseSucceeded)
	}
	collect := r.installRoleImage(t, "collect", key)
	git.workload.session.stop()
	pending := live.releaseImage(t, inFlight)
	s.wait("an accepted and linked in-progress revision", "worker", func() bool {
		var ready bool
		require(t, s.admin.QueryRow(s.ctx, `SELECT EXISTS (
SELECT FROM codename.releases r JOIN codename.operations o ON (o.org_id,o.id)=(r.org_id,r.id)
JOIN codename.revision_artifacts ra ON (ra.org_id,ra.revision_id)=(r.org_id,r.revision_id)
WHERE r.org_id=$1 AND r.id=$2 AND o.finished_at IS NULL)`, s.org, pending.Metadata.Uid).Scan(&ready))
		return ready
	})
	r.ageRegistryArtifacts(t)

	fault := filepath.Join(git.peers.dir, "registry", "drop-delete")
	require(t, os.WriteFile(fault, []byte(collect), 0o644))
	r.runRegistryGC(t, "discarded")
	proxy := git.peers.name + "-registry-tls"
	if logs := s.docker("logs", proxy); !strings.Contains(string(logs), "fixture registry committed deletion and dropped the response") {
		t.Fatal("GC failure did not originate from the dropped deletion response")
	}
	r.assertRegistryClaim(t, collect, false)
	for _, path := range []string{r.appPath() + "/artifacts/plan", r.appPath() + "/releases/plan"} {
		input := map[string]any{"baseGeneration": r.appGeneration(t)}
		if strings.HasSuffix(path, "/artifacts/plan") {
			input["digest"], input["registryRef"] = collect, r.registry
		} else {
			input["oci"] = map[string]string{"digest": collect}
		}
		reply := s.api.call(t, http.MethodPost, path, s.owner.session, input, idempotent())
		if reply.status == http.StatusCreated {
			reply = s.apply(t, reply)
		}
		refused(t, reply, http.StatusConflict, "E-RES-002")
	}
	require(t, os.Remove(fault))
	r.runRegistryGC(t, "completed")
	r.assertRegistryClaim(t, collect, true)
	layout, published := s.deployImageVariant(t, "collect")
	if published != collect {
		t.Fatal("republishing must submit the identical digest")
	}
	r.publishImage(t, layout, collect, "collect", key)
	r.submitArtifact(t, collect)
	r.runRegistryGC(t, "completed")
	r.assertRegistryManifest(t, collect, true)
	r.ageRegistryArtifacts(t)
	r.runRegistryGC(t, "completed")
	r.assertRegistryManifest(t, collect, false)
	_, built, found := strings.Cut(builderImage, "@")
	if !found {
		t.Fatal("the approved builder result has no digest")
	}
	for _, protected := range []string{built, previous, current, inFlight} {
		r.assertRegistryManifest(t, protected, true)
	}
	assertRoleCanaries(t, s)
	t.Log("별도 빌더 승인 digest, 이전·현재·진행 중 manifest, 삭제 응답 유실 뒤 충돌·재수집을 확인")
}

func (r *deployTenant) ageRegistryArtifacts(t *testing.T) {
	t.Helper()
	_, err := r.stack.admin.Exec(t.Context(), `UPDATE codename.artifact_submissions SET created_at=clock_timestamp()-interval '2 days',
 protected_until=NULL WHERE org_id=$1 AND registry_id=$2`, r.stack.org, r.registry)
	require(t, err)
}

func (r *deployTenant) runRegistryGC(t *testing.T, want string) {
	t.Helper()
	// Advance the daily trigger by enqueueing its unchanged River job kind in this installation's database.
	// The worker owns the collection callback, credentials, claim and effects.
	var id int64
	require(t, r.stack.admin.QueryRow(t.Context(), `INSERT INTO codename_queue.river_job(kind,args,max_attempts,priority,queue)
VALUES ('registry.collect','{}',1,1,'default') RETURNING id`).Scan(&id))
	r.stack.wait("registry collection cycle "+want, "worker", func() bool {
		var state string
		require(t, r.stack.admin.QueryRow(t.Context(), `SELECT state::text FROM codename_queue.river_job WHERE id=$1`, id).Scan(&state))
		if state != want && (state == "completed" || state == "discarded" || state == "cancelled") {
			t.Fatalf("registry collection ended in %s, want %s", state, want)
		}
		return state == want
	})
}

func (r *deployTenant) assertRegistryClaim(t *testing.T, digest string, wantDeleted bool) {
	t.Helper()
	var deleted bool
	require(t, r.stack.admin.QueryRow(t.Context(), `SELECT deleted_at IS NOT NULL FROM codename.registry_collection_claims
WHERE org_id=$1 AND registry_id=$2 AND digest=decode(substr($3,8),'hex')`, r.stack.org, r.registry, digest).Scan(&deleted))
	if deleted != wantDeleted {
		t.Fatalf("registry claim deletion=%t, want %t", deleted, wantDeleted)
	}
}

func (r *deployTenant) assertRegistryManifest(t *testing.T, digest string, wantPresent bool) {
	t.Helper()
	s := r.stack
	want := http.StatusNotFound
	if wantPresent {
		want = http.StatusOK
	}
	binary, err := os.Executable()
	require(t, err)
	args := []string{"--rm", "--network", "container:" + s.container(roleNetworkRole), "--cap-drop", "ALL",
		"--user", fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()), "-v", binary + ":/probe:ro",
		"-e", "CN_E2E_GC_PROBE=" + r.registryEndpoint + "/v2/" + r.repository + "/manifests/" + digest,
		"-e", fmt.Sprintf("CN_E2E_GC_PROBE_WANT=%d", want)}
	args = append(args, s.lab.trust()...)
	s.run(append(args, "--entrypoint", "/probe", verifyPeerImage, "-test.run=^TestRoleRegistryManifestProbe$", "-test.timeout=12s")...)
}

func TestRoleRegistryManifestProbe(t *testing.T) {
	address := os.Getenv("CN_E2E_GC_PROBE")
	if address == "" {
		t.Skip("OCI manifest probe in the isolated registry lab")
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodHead, address, nil)
	require(t, err)
	req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json")
	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	require(t, err)
	defer func() { require(t, response.Body.Close()) }()
	if fmt.Sprint(response.StatusCode) != os.Getenv("CN_E2E_GC_PROBE_WANT") {
		t.Fatalf("registry manifest status %d, want %s", response.StatusCode, os.Getenv("CN_E2E_GC_PROBE_WANT"))
	}
}
