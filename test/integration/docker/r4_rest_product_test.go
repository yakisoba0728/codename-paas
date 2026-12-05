//go:build integration

package docker_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/registry/attestation"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

const r4RESTEnv = "/api/v1/organizations/" + r2Org + "/projects/00000000-0000-4000-8000-0000000000a2/environments/00000000-0000-4000-8000-0000000000a3"

func TestR4RESTFirstDockerDeploymentReservesSlot(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R4_WORKER") != "1" || os.Getenv("CODENAME_TEST_POSTGRES") != "1" {
		t.Skip("CODENAME_TEST_R4_WORKER=1 CODENAME_TEST_POSTGRES=1")
	}
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	root := buildR2Binaries(t, "../../../cmd/codename-server", "../../../cmd/codename-agent")
	ctx := t.Context()
	health := &container.HealthConfig{
		Test:     []string{"CMD", "/bin/wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"},
		Interval: time.Second, Timeout: time.Second, Retries: 3,
	}
	var engine *client.Client
	var image, nextImage work.Digest
	socket := os.Getenv("CN_TEST_VM_DOCKER_SOCKET")
	if socket != "" {
		if !filepath.IsAbs(socket) || os.Getenv("CN_TEST_VM_BINARY_DIR") == "" {
			t.Fatal("VM validation needs an absolute socket and verified candidate binaries")
		}
		engine = must(client.New(client.WithHost("unix://" + socket)))
		t.Cleanup(func() { check(t, engine.Close()) })
		info := must(engine.Info(ctx, client.InfoOptions{}))
		t.Logf("VM Docker engine %s %s", info.Info.Name, info.Info.ID)
		image = loadFixtureNodes(t, ctx, []node{{engine: engine}}, roleImage, health)
		if os.Getenv("CN_TEST_VM_DOCKER_ROLLBACK") == "1" {
			must(engine.ImageTag(ctx, client.ImageTagOptions{Source: fixtureRepo + "@sha256:" + image.String(), Target: fixtureRepo + ":first"}))
			health.Interval = 2 * time.Second
			nextImage = loadFixtureNodes(t, ctx, []node{{engine: engine}}, roleImage, health)
			if image == nextImage {
				t.Fatal("VM rollback needs two distinct image digests")
			}
		}
	} else {
		var labs []testkit.DinDNode
		ctx, labs = testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: "cn-r4-rest-", UnixSocket: true})
		var nodes [3]node
		for i, lab := range labs {
			nodes[i] = newNode(t, ctx, lab, byte(i))
		}
		engine = nodes[0].engine
		image = loadFixture(t, ctx, nodes, labs[0].ImageID, health)
	}

	f := r2Setup(t, ctx, root, image)
	f.sql("UPDATE environments SET protected=false WHERE id='00000000-0000-4000-8000-0000000000a3'")
	f.removeSeedR4Slot()
	f.startRolesWithWorker(r2Config{"ReleaseRollouts": true}, nil)
	stop := f.startAgent(strings.TrimPrefix(engine.DaemonHost(), "unix://"))
	f.wait("the enrolled Docker agent has a signed writable lease", func() bool {
		var leased bool
		f.query(`SELECT coalesce((SELECT docker_workload_lease_until>statement_timestamp()
FROM agent_progress_checkpoints WHERE agent_id=$1),false)`, &leased, r2Agent)
		return leased
	})

	images := []work.Digest{image}
	if nextImage != (work.Digest{}) {
		images = append(images, nextImage)
	}
	api, intake, key := f.startR4REST(images...)
	app := api.declareApplication("r4-rest-first", 0)
	var assigned int
	f.query("SELECT count(*) FROM assignments WHERE application_id=$1", &assigned, app.Metadata.Uid)
	if assigned != 0 {
		t.Fatalf("the declaration created %d premature assignments", assigned)
	}
	op, revision := api.deploy(app, intake, key, image)
	f.waitR4Rollout(work.ID(op.Metadata.Uid).String())

	f.query("SELECT count(*) FROM assignments WHERE application_id=$1 AND target_id=$2 AND retired_at IS NULL",
		&assigned, app.Metadata.Uid, r2Target)
	var specMatch bool
	f.query(`SELECT r.immutable_spec=a.spec AND NOT (r.immutable_spec ?| ARRAY['port','repository']) FROM revisions r JOIN applications a ON (a.org_id,a.id)=(r.org_id,r.application_id)
WHERE r.id=$1`, &specMatch, revision.String())
	workloads := r4WorkloadContainers(t, engine)
	if socket != "" {
		workloads = slices.DeleteFunc(workloads, func(container container.Summary) bool {
			return container.Labels["codename.example/application"] != app.Metadata.Uid.String()
		})
	}
	if assigned != 1 || !specMatch || len(workloads) != 1 || workloads[0].Labels["codename.example/revision"] != revision.String() ||
		!strings.Contains(workloads[0].Image, image.String()) || workloads[0].State != container.StateRunning {
		t.Fatalf("first REST deployment: assignments=%d specMatch=%t workloads=%v", assigned, specMatch, workloads)
	}
	t.Logf("Docker product deployment app=%s operation=%s revision=%s digest=sha256:%s container=%s",
		app.Metadata.Uid, op.Metadata.Uid, revision, image, workloads[0].ID)
	if nextImage != (work.Digest{}) {
		api.assertVMDockerRollback(app, intake, key, engine, revision, image, nextImage)
	}
	api.assertR4RoutePlanning(intake, key, image)
	stop()
	api.assertNoReachableSlot(intake, key, image)
}

func (a r4REST) assertVMDockerRollback(app server.Application, intake postgres.SupplyIntake, key ed25519.PrivateKey,
	engine *client.Client, stable work.ID, image, nextImage work.Digest) {
	f := a.f
	f.t.Helper()
	appID := app.Metadata.Uid.String()
	path := r4RESTEnv + "/applications/" + appID
	var placement string
	f.query("SELECT id::text FROM placements WHERE application_id=$1", &placement, appID)

	a.call(http.MethodGet, path, nil, "", http.StatusOK, &app)
	next, nextRevision := a.deploy(app, intake, key, nextImage)
	nextID := next.Metadata.Uid.String()
	f.waitR4Rollout(nextID)
	f.assertR4Retired(nextID, stable.String())

	a.call(http.MethodGet, path, nil, "", http.StatusOK, &app)
	rollback := a.apply(a.plan(path+"/releases/rollback/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "placementRef": placement, "revisionRef": stable.String(),
	}))
	rollbackID := rollback.Metadata.Uid.String()
	f.waitR4Rollout(rollbackID)
	f.assertR4Retired(rollbackID, nextRevision.String())
	var active string
	f.query("SELECT active_revision_id::text FROM release_placement_states WHERE placement_id=$1", &active, placement)
	workloads := slices.DeleteFunc(r4WorkloadContainers(f.t, engine), func(item container.Summary) bool {
		return item.Labels["codename.example/application"] != appID
	})
	if active != stable.String() || len(workloads) != 1 || workloads[0].State != container.StateRunning ||
		workloads[0].Labels["codename.example/revision"] != active || !strings.Contains(workloads[0].Image, image.String()) {
		f.t.Fatalf("VM rollback operation %s active=%s workloads=%v", rollbackID, active, workloads)
	}
	f.t.Logf("Docker VM rollback operation=%s revision=%s digest=sha256:%s container=%s",
		rollbackID, stable, image, workloads[0].ID)
}

func (a r4REST) assertR4RoutePlanning(intake postgres.SupplyIntake, key ed25519.PrivateKey, image work.Digest) {
	f := a.f
	f.t.Helper()
	app := a.declareApplication("r4-rest-routes", 0, []r2Config{
		{"name": "http", "port": 8080, "protocol": "http"},
		{"name": "admin", "port": 8081, "protocol": "http"},
	})
	appID := work.ID(app.Metadata.Uid).String()
	path := r4RESTEnv + "/applications/" + appID
	digest := "sha256:" + image.String()
	a.apply(a.plan(path+"/artifacts/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "digest": digest, "registryRef": "00000000-0000-4000-8000-0000000000e1",
	}))
	request := r2Config{"baseGeneration": app.Metadata.Generation, "oci": r2Config{"digest": digest}}
	const group = "00000000-0000-4000-8000-0000000000e3"
	reject := func(path string, input r2Config, reason string) {
		f.t.Helper()
		var problem server.Problem
		a.call(http.MethodPost, path, input, "", http.StatusUnprocessableEntity, &problem)
		if problem.Code != "E-RUN-002" {
			f.t.Fatalf("%s planning produced problem %s", reason, problem.Code)
		}
	}
	routePlan := r2Config{"name": "r4-product", "baseGeneration": 0, "spec": r2Config{
		"host": r4EdgeHost, "applicationRef": appID, "service": "web", "port": "http",
		"exposure": r2Config{"mode": "edge"}, "dns": r2Config{"mode": "manual"},
		"routing": r2Config{"mode": "single", "groupRefs": []string{group}},
	}}
	reject(r4RESTEnv+"/routes/plan", routePlan, "Docker group without an edge server")
	f.sql("INSERT INTO servers (org_id,id,name,roles,network_provider) VALUES ($1,$2,'r4-edge','{edge}','byo')", r2Org, r4EdgeServer)
	f.sql("INSERT INTO targets (org_id,id,runtime,server_id) VALUES ($1,$2,'docker',$3)", r2Org, r4EdgeTarget, r4EdgeServer)
	f.sql("UPDATE placement_groups SET edge_server_id=$1 WHERE id=$2", r4EdgeServer, group)
	f.sql("INSERT INTO placement_group_targets(org_id,group_id,target_id,runtime) VALUES ($1,$2,$3,'docker')", r2Org, group, r4EdgeTarget)
	a.plan(r4RESTEnv+"/routes/plan", routePlan)
	f.seedR4EdgeRoute(appID, r4EdgeRoute, r4EdgeHost)
	f.seedR4EdgeRoute(appID, r4AliasRoute, r4AliasHost)
	f.sql("UPDATE routes SET port_name='admin' WHERE id=$1", r4AliasRoute)
	reject(path+"/releases/plan", request, "routes on different backend ports")
	f.sql("UPDATE routes SET port_name='http' WHERE id=$1", r4AliasRoute)
	a.plan(path+"/releases/plan", request)
	f.seedR4Tunnel(r4EdgeRoute)
	reject(path+"/releases/plan", request, "unconnected tunnel")
	var unchanged bool
	f.query("SELECT route_generation=1 AND observed_generation=0 FROM routes WHERE id=$1", &unchanged, r4EdgeRoute)
	if !unchanged {
		f.t.Fatal("rejected plans changed the route")
	}
	f.connectR4Tunnel(r4EdgeRoute)
	operation := a.apply(a.plan(path+"/releases/plan", request))
	a.finalizeOCI(operation, intake, key, image)
	var approved string
	f.query(`SELECT string_agg(profile || ':' || logical_step_no || ':' || extra_step_no, ',' ORDER BY route_ordinal)
FROM approved_docker_route_shifts WHERE operation_id=$1 AND route_generation=2
  AND (profile='edge' OR tunnel_id=(SELECT tunnel_id FROM routes WHERE id=$2))`,
		&approved, work.ID(operation.Metadata.Uid).String(), r4EdgeRoute)
	if approved != "tunnel:2:5,edge:2:6" {
		f.t.Fatalf("approved mixed route order and signed steps: %q", approved)
	}
}

func (f *r2Fixture) removeSeedR4Slot() {
	f.t.Helper()
	f.sql(`WITH removed AS (
    DELETE FROM assignments WHERE application_id=$1 RETURNING org_id,reservation_id
)
DELETE FROM runtime_reservations r USING removed
WHERE (r.org_id,r.id)=(removed.org_id,removed.reservation_id)`, r2App)
}

func (a r4REST) assertNoReachableSlot(intake postgres.SupplyIntake, key ed25519.PrivateKey, image work.Digest) {
	f := a.f
	f.t.Helper()
	f.waitWithin(30*time.Second, "the Docker agent lease expires after disconnect", func() bool {
		var expired bool
		f.query("SELECT docker_workload_lease_until<=statement_timestamp() FROM agent_progress_checkpoints WHERE agent_id=$1", &expired, r2Agent)
		return expired
	})
	app := a.declareApplication("r4-rest-offline", 0)
	op, _ := a.deploy(app, intake, key, image)
	operation := work.ID(op.Metadata.Uid).String()
	f.wait("deployment explicitly fails for lack of a live slot", func() bool {
		var phase string
		f.query("SELECT phase::text FROM operations WHERE id=$1", &phase, operation)
		return phase == "Failed"
	})
	var result server.Operation
	a.call(http.MethodGet, "/api/v1/operations/"+operation, nil, "", 200, &result)
	if result.Status == nil || result.Status.Problem == nil || result.Status.Problem.Code != "E-RUN-002" {
		f.t.Fatalf("missing capacity refusal in operation status: %+v", result.Status)
	}
	var assigned int
	f.query("SELECT count(*) FROM assignments WHERE application_id=$1", &assigned, app.Metadata.Uid)
	if assigned != 0 {
		f.t.Fatalf("the offline deployment created %d assignments", assigned)
	}
}

type r4REST struct {
	f               *r2Fixture
	address, bearer string
	client          *http.Client
}

func (f *r2Fixture) startR4REST(images ...work.Digest) (r4REST, postgres.SupplyIntake, ed25519.PrivateKey) {
	return f.startR4RESTAt("https://example.invalid", images...)
}

func (f *r2Fixture) startR4RESTAt(origin string, images ...work.Digest) (r4REST, postgres.SupplyIntake, ed25519.PrivateKey) {
	f.t.Helper()
	installation := r2ID(r2Installation)
	store := must(postgres.Open(f.ctx, f.dsns["api"], postgres.API, 3))
	f.t.Cleanup(store.Close)
	var raw [32]byte
	rand.Read(raw[:])
	defer clear(raw[:])
	key := secretvalue.New(raw[:])
	f.t.Cleanup(key.Destroy)
	backend := must(postgres.NewIdentityStore(store, installation, key))
	auth := must(identity.New(backend, clock.Real{}, id.Random{}, installation, key))
	operator := must(model.NewInstallAction(installation,
		must(model.NewSubject(model.SubjectID(installation), model.SubjectHuman)), model.InstallBootstrap))
	bearer := f.seedR4RESTSession(raw[:], installation)
	public, private, err := ed25519.GenerateKey(nil)
	check(f.t, err)
	verifier := attestation.OCIKeys(func(work.ID, work.ID, work.Generation) (ed25519.PublicKey, bool) { return public, true })
	system := must(model.NewSubject(model.SubjectID(installation), model.SubjectSystem))
	intake := must(store.NewSupplyIntake(installation, system, id.Random{}, verifier))
	run, cancel := context.WithCancel(f.ctx)
	address := r2Address(f.t)
	directory := testkit.ShortUnixSocketDir(f.t)
	api, err := bootstrap.StartReleaseAPI(run, bootstrap.APIConfig{
		ManagementAddress: address, ManagementOrigin: "http://" + address, BootstrapSocket: filepath.Join(directory, "bootstrap.sock"),
		AccessProfile: "local", IsolationProfile: "standard", TLSTermination: "local",
	}, bootstrap.IdentityAPIDependencies(auth, backend, operator), bootstrap.ReleaseDependencies{
		Store: store, Identity: backend, Installation: installation, CursorKey: work.Digest{1},
		PlanKey: key, StepUp: auth, Confirmation: auth.ConsumeConfirmationInTx, RouteTXT: f.routeTXT,
		KubernetesRoute: f.kubernetesRoute,
		GitHubIntake:    cpipc.Endpoint{Path: filepath.Join(directory, "supply.sock"), PeerUID: uint32(os.Geteuid()) + 1},
		GitHubPrincipal: model.SubjectID(installation), SupplyIntake: &bootstrap.SupplyIntakeConfig{OCIVerifier: verifier},
		InspectPrivateRegistry: func(_ context.Context, input ports.RegistryInspection) ([]string, error) {
			if input.Registry != r2ID("00000000-0000-4000-8000-0000000000e1") || !slices.Contains(images, input.Digest) || input.PullVersion == (work.ID{}) {
				f.t.Error("private artifact inspection escaped the fixture registry, digest or approval")
			}
			return []string{"linux/amd64"}, nil
		},
		InspectRegistry: func(_ context.Context, account postgres.ArtifactRegistry, digest work.Digest) ([]string, error) {
			if account.Origin != origin || !slices.Contains(images, digest) {
				f.t.Error("artifact inspection escaped the fixture registry or digest")
			}
			return []string{"linux/amd64"}, nil
		},
	})
	if err != nil {
		cancel()
		f.t.Fatal(err)
	}
	httpClient := &http.Client{Timeout: 5 * time.Second}
	f.t.Cleanup(func() { httpClient.CloseIdleConnections(); cancel(); check(f.t, api.Wait()) })
	return r4REST{f: f, address: "http://" + address, bearer: bearer, client: httpClient}, intake, private
}

func (f *r2Fixture) seedR4RESTSession(key []byte, installation work.ID) string {
	f.t.Helper()

	macKey := r4IdentityDigest(key, "codename/identity/mac/v1", installation[:])
	defer clear(macKey)
	var raw [32]byte
	rand.Read(raw[:])
	defer clear(raw[:])
	f.sql("UPDATE human_sessions SET session_mac=$1 WHERE id='00000000-0000-4000-8000-0000000000df'",
		r4IdentityDigest(macKey, "codename/identity/v1/cdn_session_", raw[:]))
	return "cdn_session_" + base64.RawURLEncoding.EncodeToString(raw[:])
}

func r4IdentityDigest(secret []byte, label string, value []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(label))
	_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(value))))
	_, _ = mac.Write(value)
	return mac.Sum(nil)
}

func (a r4REST) declareApplication(name string, minReady int, ports ...[]r2Config) server.Application {
	return a.declareApplicationWithImage(name, fixtureRepo+":fixture", minReady, ports...)
}

func (a r4REST) declareApplicationWithImage(name, reference string, minReady int, ports ...[]r2Config) server.Application {
	t := a.f.t
	t.Helper()
	servicePorts := []r2Config{{"name": "http", "port": 8080, "protocol": "http"}}
	if len(ports) != 0 {
		servicePorts = ports[0]
	}
	spec := r2Config{
		"source": r2Config{"image": reference},
		"services": r2Config{"web": r2Config{"type": "web", "availability": "replicated",
			"ports": servicePorts}},
		"placements": []r2Config{{"name": "primary", "service": "web", "replicas": 1,
			"groupRef": "00000000-0000-4000-8000-0000000000e3",
			"rollout":  r2Config{"minReadySeconds": minReady, "drainTimeout": r4DrainSeconds}}},
	}
	body := r2Config{"documents": []r2Config{{"apiVersion": "codename.example/v1alpha1", "kind": "Application",
		"metadata": r2Config{"name": name}, "spec": spec}}}
	var diff struct{ BaseGenerations map[string]int }
	a.call(http.MethodPost, r4RESTEnv+"/spec/diff", body, "", 200, &diff)
	body["baseGenerations"] = diff.BaseGenerations
	a.apply(a.plan(r4RESTEnv+"/spec/plan", body))
	var page struct{ Items []server.Application }
	a.call(http.MethodGet, r4RESTEnv+"/applications", nil, "", 200, &page)
	for _, app := range page.Items {
		if app.Metadata.Name == name {
			return app
		}
	}
	t.Fatal("the REST application is missing from inventory")
	return server.Application{}
}

func (a r4REST) deploy(app server.Application, intake postgres.SupplyIntake, key ed25519.PrivateKey, image work.Digest) (server.Operation, work.ID) {
	a.f.t.Helper()
	path := r4RESTEnv + "/applications/" + work.ID(app.Metadata.Uid).String()
	a.apply(a.plan(path+"/artifacts/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "digest": "sha256:" + image.String(), "registryRef": "00000000-0000-4000-8000-0000000000e1",
	}))
	request := r2Config{"baseGeneration": app.Metadata.Generation, "oci": r2Config{"digest": "sha256:" + image.String()}}
	op := a.apply(a.plan(path+"/releases/plan", request))
	return op, a.finalizeOCI(op, intake, key, image)
}

func (a r4REST) finalizeOCI(op server.Operation, intake postgres.SupplyIntake, key ed25519.PrivateKey, image work.Digest) work.ID {
	a.f.t.Helper()
	ref := ports.SupplyWorkRef{Organization: r2ID(r2Org), Operation: model.OperationID(op.Metadata.Uid), TrustGeneration: 1}
	job := must(intake.Load(a.f.ctx, ref))
	if job == nil || job.Ready || job.Source.Image != image {
		a.f.t.Fatalf("incorrect approved image source: %+v", job)
	}
	proof := ports.OCIApproval{Platforms: []string{"linux/amd64"}}
	proof.Signature = ed25519.Sign(key, must(attestation.OCIApprovalMessage(*job, proof.Platforms)))
	return must(intake.Finalize(a.f.ctx, ports.SupplyResult{Ref: ref, OCI: &proof}))
}

func (a r4REST) plan(path string, input r2Config) server.ChangePlan {
	var p server.ChangePlan
	a.call(http.MethodPost, path, input, "", 201, &p)
	return p
}

func (a r4REST) apply(plan server.ChangePlan) server.Operation {
	var op server.Operation
	a.call(http.MethodPost, "/api/v1/change-plans/"+work.ID(plan.Metadata.Uid).String()+"/apply",
		r2Config{}, strconv.Quote(plan.Status.Digest), 202, &op)
	return op
}

func (a r4REST) call(method, path string, body any, etag string, status int, out any) {
	a.callWithHeaders(method, path, body, etag, status, out, nil)
}

func (a r4REST) callWithHeaders(method, path string, body any, etag string, status int, out any, headers map[string]string) {
	t := a.f.t
	t.Helper()
	var stream io.Reader
	if body != nil {
		stream = bytes.NewReader(must(json.Marshal(body)))
	}
	req := must(http.NewRequestWithContext(t.Context(), method, a.address+path, stream))
	req.Header.Set("Authorization", "Bearer "+a.bearer)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", rand.Text())
	}
	if etag != "" {
		req.Header.Set("If-Match", etag)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	response := must(a.client.Do(req))
	defer response.Body.Close()
	payload := must(io.ReadAll(io.LimitReader(response.Body, 1<<20)))
	if response.StatusCode != status {
		t.Fatalf("%s %s returned %d, expected %d: %s", method, path, response.StatusCode, status, payload)
	}
	if out != nil {
		check(t, json.Unmarshal(payload, out))
	}
}
