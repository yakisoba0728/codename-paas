//go:build linux && deploy && integration

package e2e

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/registry/attestation"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/moby/moby/client"
)

const deployRepository = "e2e/workload"
const deployIntakeDir = "/run/codename/deploy-intake"

func prepareDeployStack(s *fullStack) {
	s.lab.addresses[registryRole] = s.lab.hostAddress(echoHost).Next()
	s.lab.addresses[publisherRole] = s.lab.hostAddress(registryRole).Next()
	s.startRegistry()
}

func (s *fullStack) configureDeployIntake(t *testing.T, org, registry work.ID, key ed25519.PublicKey) {
	t.Helper()
	dir := filepath.Join(s.dir, "run", "deploy-intake")
	require(t, os.Mkdir(dir, 0o750))
	require(t, os.Chmod(dir, os.ModeSetgid|0o750))
	socket := deployIntakeDir + "/intake.sock"
	trust := marshalDeploy(t, []map[string]any{{
		"Organization": org, "Registry": registry, "Generation": 1, "PublicKey": []byte(key),
	}})

	s.stopRole("api")
	s.stopRole("worker")
	s.own(os.Geteuid(), "worker")
	require(t, os.Remove(filepath.Join(s.dir, "worker", "server.json")))
	s.write("api/oci-trust.json", trust, 0o600)
	s.write("worker/oci-trust.json", trust, 0o600)
	s.apiEnv["CODENAME_SUPPLY_INTAKE"] = "1"
	s.apiEnv["CODENAME_GITHUB_INTAKE_SOCKET"] = socket
	s.apiEnv["CODENAME_GITHUB_WORKER_UID"] = strconv.Itoa(workerUID)
	s.apiEnv["CODENAME_OCI_TRUST_KEYS_FILE"] = filepath.Join(s.dir, "api", "oci-trust.json")
	s.roleOptions = map[string][]string{
		"api":    {"-v", dir + ":" + deployIntakeDir},
		"worker": {"-e", "CODENAME_OCI_TRUST_KEYS_FILE=/etc/codename/worker/oci-trust.json"},
	}
	s.startAPI()
	s.startWorkerWith(map[string]any{"SupplyIntake": endpoint{socket, os.Geteuid()}},
		[]string{"-v", dir + ":" + deployIntakeDir + ":ro"})
}

func marshalDeploy(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	require(t, err)
	return raw
}

// deployImage packs the HTTP test workload into a single OCI layer for the external CI publisher.
func (s *fullStack) deployImage(t *testing.T) (string, string) {
	t.Helper()
	layout := filepath.Join(s.dir, "deploy-oci")
	blobs := filepath.Join(layout, "blobs", "sha256")
	require(t, os.MkdirAll(blobs, 0o755))
	binary := filepath.Join(layout, "responder")
	out, err := execargv.RunProductFixtureGo(s.ctx, "test", "-c", "-tags=deploy,integration", "-o", binary, "./deployfixture")
	if err != nil {
		t.Fatalf("build the HTTP fixture: %s: %s", redacted(err.Error()), redacted(out))
	}
	responder, err := os.ReadFile(binary)
	require(t, err)

	writeBlob := func(mediaType string, data []byte) ociDescriptor {
		digest := digestOf(data)
		require(t, os.WriteFile(filepath.Join(blobs, strings.TrimPrefix(digest, "sha256:")), data, 0o644))
		return ociDescriptor{MediaType: mediaType, Digest: digest, Size: int64(len(data))}
	}
	var packed bytes.Buffer
	layer := tar.NewWriter(&packed)
	require(t, layer.WriteHeader(&tar.Header{Name: "responder", Mode: 0o755, Size: int64(len(responder))}))
	_, err = layer.Write(responder)
	require(t, err)
	require(t, layer.Close())
	content := writeBlob("application/vnd.oci.image.layer.v1.tar", packed.Bytes())
	config := writeBlob("application/vnd.oci.image.config.v1+json", marshalDeploy(t, map[string]any{
		"os": "linux", "architecture": runtime.GOARCH,
		"config": map[string]any{"Entrypoint": []string{"/responder", "-test.run=^TestServeWorkload$"}, "User": "65532:65532",
			"Env": []string{"CN_E2E_DEPLOY_FIXTURE=1"}, "Healthcheck": map[string]any{"Test": []string{"CMD", "/responder", "-test.run=^TestWorkloadHealth$"},
				"Interval": time.Second, "Timeout": 2 * time.Second, "Retries": 3}},
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{content.Digest}},
	}))
	manifest := writeBlob(ociManifestType, marshalDeploy(t, map[string]any{
		"schemaVersion": 2, "mediaType": ociManifestType, "config": config, "layers": []ociDescriptor{content},
	}))
	return layout, manifest.Digest
}

func (s *fullStack) deployEnvironment(t *testing.T, node *stackNode) (string, work.ID) {
	t.Helper()
	org := "/api/v1/organizations/" + s.org
	s.planApply(t, org+"/projects/plan", map[string]any{"name": "deploy-project", "baseGeneration": 0})
	project := org + "/projects/" + s.namedUID(t, org+"/projects", "deploy-project").String()
	s.planApply(t, project+"/environments/plan", map[string]any{"name": "deploy-env", "baseGeneration": 0})
	env := project + "/environments/" + s.namedUID(t, project+"/environments", "deploy-env").String()
	s.applyDeclaration(t, env, "PlacementGroup", "deploy-group", groupPlan("deploy-group", node.server.String())["spec"])
	return env, s.namedUID(t, org+"/placement-groups", "deploy-group")
}

func TestDeployAdvisories(t *testing.T) {
	s := startFullStack(t, prepareDeployStack)
	org := "/api/v1/organizations/" + s.org
	s.planApply(t, org+"/registries/plan", map[string]any{"name": "deploy-registry", "baseGeneration": 0,
		"origin": s.registryOrigin(), "repository": deployRepository})
	registry := s.supplyUID(t, org+"/registries", "deploy-registry")
	orgID := parseID(t, s.org)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	defer clear(private)
	s.configureDeployIntake(t, orgID, registry, public)

	layout, digest := s.deployImage(t)
	rawDigest, err := hex.DecodeString(strings.TrimPrefix(digest, "sha256:"))
	require(t, err)
	image := work.Digest(rawDigest)
	proof := ports.OCIApproval{Platforms: []string{"linux/" + runtime.GOARCH}}
	repository := s.registryOrigin() + "/" + deployRepository
	message, err := attestation.OCIApprovalMessage(ports.SupplyJob{
		Ref:    ports.SupplyWorkRef{Organization: orgID},
		Source: ports.DeploymentSource{Registry: registry, RegistryGeneration: 1, Repository: repository, Image: image},
	}, proof.Platforms)
	require(t, err)
	proof.Signature = ed25519.Sign(private, message)
	host := s.lab.host(registryRole)
	s.publish(layout, publishJob{Registry: host, Repository: deployRepository, Tag: "workload", Image: digest,
		Approval: string(marshalDeploy(t, proof))})

	daemon := s.daemons()[0]
	_, err = s.engine.NetworkConnect(s.ctx, s.lab.name, client.NetworkConnectOptions{Container: daemon.Name})
	require(t, err)
	s.docker("exec", daemon.Name, "sh", "-c", "mkdir -p /etc/docker/certs.d/$1 && printf '%b' \"$2\" > /etc/docker/certs.d/$1/ca.crt",
		"sh", host, strings.ReplaceAll(string(pemBlock("CERTIFICATE", s.lab.ca.Raw)), "\n", "\\n"))
	node := s.enrollNode(t, "deploy-node", daemon)
	environment, group := s.deployEnvironment(t, node)
	s.applyDeclaration(t, environment, "Application", "deploy-app", map[string]any{
		"source": map[string]any{"image": host + "/" + deployRepository + ":workload"},
		"services": map[string]any{"web": map[string]any{"type": "web", "availability": "replicated",
			"ports": []map[string]any{{"name": "http", "port": 8080, "protocol": "http"}}}},
		"placements": []map[string]any{{"name": "default", "service": "web", "groupRef": group, "replicas": 1}},
	})
	app := environment + "/applications/" + s.namedUID(t, environment+"/applications", "deploy-app").String()
	s.planApply(t, app+"/artifacts/plan", map[string]any{"baseGeneration": 1, "digest": digest, "registryRef": registry})
	release := s.planApply(t, app+"/releases/plan", map[string]any{"baseGeneration": 1, "oci": map[string]string{"digest": digest}})
	operation := "/api/v1/operations/" + work.ID(release.Metadata.Uid).String()
	deadline := time.NewTimer(3 * time.Minute)
	defer deadline.Stop()
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	var current server.Operation
	for {
		decode(t, s.api.call(t, http.MethodGet, operation, s.owner.session, nil, nil), http.StatusOK, "read the deployment operation", &current)
		if current.Status != nil {
			if current.Status.Phase == server.OperationPhaseSucceeded {
				break
			}
			if current.Status.Phase == server.OperationPhaseFailed || current.Status.Phase == server.OperationPhaseHeld {
				t.Fatalf("the OCI deployment failed: %s", redacted(marshalDeploy(t, current.Status)))
			}
		}
		select {
		case <-deadline.C:
			t.Fatalf("the OCI deployment did not succeed: %s, engine: %s",
				redacted(marshalDeploy(t, current.Status)), redacted(strings.Join(node.engineState(t), "\n")))
		case <-poll.C:
		}
	}
	t.Log("출시 worker가 서명된 OCI 공급을 확정하고 출시 에이전트가 배포를 완료했다")
	if leaks := s.leakedCanaries(t); len(leaks) != 0 {
		t.Fatalf("credential appears on %v", leaks)
	}
}
