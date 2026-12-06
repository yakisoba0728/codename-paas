//go:build linux && deploy && integration

package e2e

import (
	"archive/tar"
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/registry/attestation"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/client"
)

const deployIntakeDir = "/run/codename/deploy-intake"

func prepareDeployStack(s *fullStack) {
	s.lab.addresses[registryRole] = s.lab.hostAddress(echoHost).Next()
	s.lab.addresses[publisherRole] = s.lab.hostAddress(registryRole).Next()
	s.startRegistry()
}

type deployRegistryTrust struct {
	Organization, Registry work.ID
	Generation             int
	PublicKey              []byte
}

func (s *fullStack) configureDeployIntake(t *testing.T, trustKeys []deployRegistryTrust, workerConfigs ...map[string]any) {
	t.Helper()
	dir := filepath.Join(s.dir, "run", "deploy-intake")
	require(t, os.Mkdir(dir, 0o750))
	require(t, os.Chmod(dir, os.ModeSetgid|0o750))
	socket := deployIntakeDir + "/intake.sock"
	trust := marshalDeploy(t, trustKeys)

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
	if s.roleOptions == nil {
		s.roleOptions = map[string][]string{}
	}
	s.roleOptions["api"] = append(s.roleOptions["api"], "-v", dir+":"+deployIntakeDir)
	s.roleOptions["worker"] = append(s.roleOptions["worker"], "-e", "CODENAME_OCI_TRUST_KEYS_FILE=/etc/codename/worker/oci-trust.json")
	s.startAPI()
	settings := map[string]any{"SupplyIntake": endpoint{socket, os.Geteuid()}}
	for _, config := range workerConfigs {
		maps.Copy(settings, config)
	}
	s.startWorkerWith(settings, []string{"-v", dir + ":" + deployIntakeDir + ":ro"})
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
	return s.deployImageVariant(t, "default")
}

func (s *fullStack) deployImageVariant(t *testing.T, variant string) (string, string) {
	t.Helper()
	layout := filepath.Join(s.dir, "deploy-oci")
	blobs := filepath.Join(layout, "blobs", "sha256")
	require(t, os.MkdirAll(blobs, 0o755))
	binary := filepath.Join(layout, "responder")
	if _, err := os.Stat(binary); os.IsNotExist(err) {
		out, err := execargv.RunProductFixtureGo(s.ctx, "test", "-c", "-tags=deploy,integration", "-o", binary, "./deployfixture")
		if err != nil {
			t.Fatalf("build the HTTP fixture: %s: %s", redacted(err.Error()), redacted(out))
		}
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
			"Env": []string{"CN_E2E_DEPLOY_FIXTURE=1", "CN_E2E_DEPLOY_VARIANT=" + variant}, "Healthcheck": map[string]any{"Test": []string{"CMD", "/responder", "-test.run=^TestWorkloadHealth$"},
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
	edge, _ := s.addServer(t, "deploy-edge", "edge")
	return s.deployGroup(t, edge, node.server.String())
}

func (s *fullStack) deployGroup(t *testing.T, edge work.ID, servers ...string) (string, work.ID) {
	t.Helper()
	org := "/api/v1/organizations/" + s.org
	s.planApply(t, org+"/projects/plan", map[string]any{"name": "deploy-project", "baseGeneration": 0})
	project := org + "/projects/" + s.namedUID(t, org+"/projects", "deploy-project").String()
	s.planApply(t, project+"/environments/plan", map[string]any{"name": "deploy-env", "baseGeneration": 0})
	env := project + "/environments/" + s.namedUID(t, project+"/environments", "deploy-env").String()
	group := groupPlan("deploy-group", append(slices.Clone(servers), edge.String())...)["spec"].(map[string]any)
	group["edgeServerRef"] = edge
	s.applyDeclaration(t, env, "PlacementGroup", "deploy-group", group)
	return env, s.namedUID(t, org+"/placement-groups", "deploy-group")
}

type deployTenant struct {
	stack                                              *fullStack
	node                                               *stackNode
	owner                                              caller
	repository                                         string
	registry                                           work.ID
	generation                                         server.Generation
	environment, application, group, placement, secret string
	operation                                          string
	registryEndpoint                                   string
	registryAuth                                       []byte
}

func (r *deployTenant) orgPath() string { return "/api/v1/organizations/" + r.stack.org }
func (r *deployTenant) appPath() string { return r.environment + "/applications/" + r.application }

func prepareDeployTenant(t *testing.T, s *fullStack, repository string) *deployTenant {
	t.Helper()
	r := &deployTenant{stack: s, repository: repository}
	r.owner = caller{"owner", s.owner.session, s.api}
	s.planApply(t, r.orgPath()+"/registries/plan", map[string]any{"name": "deploy-registry", "baseGeneration": 0,
		"origin": s.registryOrigin(), "repository": repository})
	r.registry = s.supplyUID(t, r.orgPath()+"/registries", "deploy-registry")
	return r
}

func TestDeployAdvisories(t *testing.T) {
	s := startFullStack(t, prepareDeployStack)
	victimStack := s.deployVictim(t)
	own := prepareDeployTenant(t, s, "e2e/workload")
	victim := prepareDeployTenant(t, victimStack, "e2e/victim")
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	defer clear(private)
	s.configureDeployIntake(t, []deployRegistryTrust{
		{parseID(t, s.org), own.registry, 1, public},
		{parseID(t, victimStack.org), victim.registry, 1, public},
	})
	victim.owner.api, victimStack.api, own.owner.api = s.api, s.api, s.api

	layout, digest := s.deployImage(t)
	daemons := s.daemons()
	own.deploy(t, daemons[0], layout, digest, private)
	victim.deploy(t, daemons[1], layout, digest, private)
	runDeployCases(t, s, own, victim, daemons[2])
}

func (r *deployTenant) deploy(t *testing.T, daemon testkit.DinDNode, layout, digest string, private ed25519.PrivateKey) {
	t.Helper()
	s := r.stack
	r.publishImage(t, layout, digest, "workload", private)
	r.connectRegistry(t, daemon)
	r.node = s.enrollNode(t, "node-"+r.repository[strings.IndexByte(r.repository, '/')+1:], daemon)
	r.declareApp(t, r.node)
	r.submitArtifact(t, digest)
	release := r.releaseImage(t, digest)
	r.operation = "/api/v1/operations/" + work.ID(release.Metadata.Uid).String()
	defer func() {
		if t.Failed() {
			t.Logf("deployment engine: %s", redacted(strings.Join(r.node.engineState(t), "\n")))
		}
	}()
	s.waitProductOperation(t, release.Metadata.Uid, server.OperationPhaseSucceeded)
	r.generation = r.appGeneration(t)
	require(t, s.admin.QueryRow(s.ctx, `SELECT id::text FROM codename.placements
WHERE org_id=$1 AND application_id=$2 AND name='default'`, s.org, r.application).Scan(&r.placement))
	t.Logf("조직 %s의 출시 worker·에이전트 OCI 공급 확정과 배포 완료", s.org)
	assertRoleCanaries(t, s)
}

func (r *deployTenant) publishImage(t *testing.T, layout, digest, tag string, private ed25519.PrivateKey) {
	t.Helper()
	s := r.stack
	orgID := parseID(t, s.org)
	registry := r.registry

	rawDigest, err := hex.DecodeString(strings.TrimPrefix(digest, "sha256:"))
	require(t, err)
	image := work.Digest(rawDigest)
	proof := ports.OCIApproval{Platforms: []string{"linux/" + runtime.GOARCH}}
	origin := cmp.Or(r.registryEndpoint, s.registryOrigin())
	repository := origin + "/" + r.repository
	message, err := attestation.OCIApprovalMessage(ports.SupplyJob{
		Ref:    ports.SupplyWorkRef{Organization: orgID},
		Source: ports.DeploymentSource{Registry: registry, RegistryGeneration: 1, Repository: repository, Image: image},
	}, proof.Platforms)
	require(t, err)
	proof.Signature = ed25519.Sign(private, message)
	job := publishJob{Registry: strings.TrimPrefix(origin, "https://"), Repository: r.repository, Tag: tag, Image: digest,
		Approval: string(marshalDeploy(t, proof))}
	s.publish(layout, job, r.registryAuth)
}

func (r *deployTenant) connectRegistry(t *testing.T, daemon testkit.DinDNode) {
	t.Helper()
	s := r.stack
	host := s.lab.host(registryRole)
	_, err := s.engine.NetworkConnect(s.ctx, s.lab.name, client.NetworkConnectOptions{Container: daemon.Name})
	require(t, err)
	s.docker("exec", daemon.Name, "sh", "-c", "mkdir -p /etc/docker/certs.d/$1 && printf '%b' \"$2\" > /etc/docker/certs.d/$1/ca.crt",
		"sh", host, strings.ReplaceAll(string(pemBlock("CERTIFICATE", s.lab.ca.Raw)), "\n", "\\n"))
}

func (r *deployTenant) declareApp(t *testing.T, node *stackNode) {
	t.Helper()
	s := r.stack
	environment, group := s.deployEnvironment(t, node)
	r.environment, r.group = environment, group.String()
	s.applyDeclaration(t, environment, "Application", "deploy-app", r.appSpec())
	r.application = s.namedUID(t, environment+"/applications", "deploy-app").String()
}

func (r *deployTenant) appGeneration(t *testing.T) server.Generation {
	t.Helper()
	var application server.Application
	decode(t, r.owner.get(t, "read deployed application", r.appPath()), http.StatusOK, "application", &application)
	return application.Metadata.Generation
}

func (r *deployTenant) submitArtifact(t *testing.T, digest string) {
	t.Helper()
	r.stack.planApply(t, r.appPath()+"/artifacts/plan", map[string]any{
		"baseGeneration": r.appGeneration(t), "digest": digest, "registryRef": r.registry,
	})
}

func (r *deployTenant) releaseImage(t *testing.T, digest string) server.Operation {
	t.Helper()
	return r.stack.planApply(t, r.appPath()+"/releases/plan", map[string]any{
		"baseGeneration": r.appGeneration(t), "oci": map[string]string{"digest": digest},
	})
}

func (r *deployTenant) appSpec() map[string]any {
	return map[string]any{
		"source": map[string]any{"image": strings.TrimPrefix(cmp.Or(r.registryEndpoint, r.stack.registryOrigin()), "https://") + "/" + r.repository + ":workload"},
		"services": map[string]any{"web": map[string]any{"type": "web", "availability": "replicated",
			"ports": []map[string]any{{"name": "http", "port": 8080, "protocol": "http"}}}},
		"placements": []map[string]any{{"name": "default", "service": "web", "groupRef": r.group, "replicas": 1}},
	}
}
