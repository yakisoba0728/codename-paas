//go:build integration

package docker_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	d035KPlacement = "00000000-0000-4000-8000-000000000301"
	d035DPlacement = "00000000-0000-4000-8000-000000000302"
	d035Registry   = "00000000-0000-4000-8000-0000000000e1"
)

func TestD035MixedReleaseProduct(t *testing.T) {
	f, lab, engine, image := d035MixedFixture(t)
	f.startAgent(strings.TrimPrefix(engine.DaemonHost(), "unix://"))
	api, intake, key := f.startR4REST(image)
	app, path := d035MixedApplication(api, image)
	op := api.apply(api.plan(path+"/releases/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "oci": r2Config{"digest": "sha256:" + image.String()},
		"placementRefs": []string{d035KPlacement, d035DPlacement},
	}))
	revision := api.finalizeOCI(op, intake, key, image)
	f.waitR4Rollout(op.Metadata.Uid.String())

	var dockerPrepares, active, artifacts, revisions, releases int
	f.query(`SELECT count(*) FROM work_receipts
WHERE operation_id=$1 AND agent_id=$2 AND step_no=6 AND phase='Completed' AND coalesce(result_code,'')=''`,
		&dockerPrepares, op.Metadata.Uid, r2Agent)
	f.query(`SELECT count(*) FROM release_placement_states WHERE application_id=$1 AND active_revision_id=$2 AND last_healthy_revision_id=$2`,
		&active, app.Metadata.Uid, revision.String())
	f.query(`SELECT count(*) FROM artifact_submissions WHERE application_id=$1`, &artifacts, app.Metadata.Uid)
	f.query(`SELECT count(*) FROM revisions WHERE application_id=$1`, &revisions, app.Metadata.Uid)
	f.query(`SELECT count(*) FROM releases WHERE application_id=$1`, &releases, app.Metadata.Uid)
	if dockerPrepares != 1 || active != 2 || artifacts != 1 || revisions != 1 || releases != 1 {
		t.Fatalf("Docker prepares=%d active placements=%d artifacts=%d revisions=%d releases=%d",
			dockerPrepares, active, artifacts, revisions, releases)
	}
	d035AssertWorkloads(t, lab, engine, revision, image)
}

func TestD035IndependentApprovalsProduct(t *testing.T) {
	f, lab, engine, image := d035MixedFixture(t)
	f.startAgent(strings.TrimPrefix(engine.DaemonHost(), "unix://"))
	api, intake, key := f.startR4REST(image)
	app, path := d035MixedApplication(api, image)
	first := api.apply(api.plan(path+"/releases/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "oci": r2Config{"digest": "sha256:" + image.String()},
		"placementRefs": []string{d035DPlacement},
	}))
	revision := api.finalizeOCI(first, intake, key, image)
	planK := func() server.ChangePlan {
		api.call(http.MethodGet, path, nil, "", 200, &app)
		return api.plan(path+"/releases/plan", r2Config{
			"baseGeneration": app.Metadata.Generation, "revisionRef": revision.String(),
			"placementRefs": []string{d035KPlacement},
		})
	}
	concurrent := planK()
	var conflict server.Problem
	api.call(http.MethodPost, "/api/v1/change-plans/"+concurrent.Metadata.Uid.String()+"/apply", r2Config{},
		strconv.Quote(concurrent.Status.Digest), http.StatusConflict, &conflict)
	if conflict.Code != "E-RES-002" || conflict.OperationRef == nil || *conflict.OperationRef != first.Metadata.Uid {
		t.Fatalf("parallel approval did not identify operation %s: %+v", first.Metadata.Uid, conflict)
	}
	f.waitR4Rollout(first.Metadata.Uid.String())
	second := api.apply(planK())
	f.waitR4Rollout(second.Metadata.Uid.String())
	var active, artifacts, revisions, releases int
	f.query(`SELECT count(*) FROM release_placement_states WHERE application_id=$1 AND active_revision_id=$2`, &active, app.Metadata.Uid, revision.String())
	f.query(`SELECT count(*) FROM artifact_submissions WHERE application_id=$1`, &artifacts, app.Metadata.Uid)
	f.query(`SELECT count(*) FROM revisions WHERE application_id=$1`, &revisions, app.Metadata.Uid)
	f.query(`SELECT count(*) FROM releases WHERE application_id=$1`, &releases, app.Metadata.Uid)
	if active != 2 || artifacts != 1 || revisions != 1 || releases != 2 {
		t.Fatalf("active placements=%d artifacts=%d revisions=%d releases=%d", active, artifacts, revisions, releases)
	}
	d035AssertWorkloads(t, lab, engine, revision, image)
}

func TestD035MixedRestartProduct(t *testing.T) {
	f, lab, engine, image := d035MixedFixture(t)
	f.startAgent(strings.TrimPrefix(engine.DaemonHost(), "unix://"))
	api, intake, key := f.startR4REST(image)
	app, path := d035MixedApplication(api, image)
	release := api.apply(api.plan(path+"/releases/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "oci": r2Config{"digest": "sha256:" + image.String()},
		"placementRefs": []string{d035KPlacement, d035DPlacement},
	}))
	revision := api.finalizeOCI(release, intake, key, image)
	f.waitR4Rollout(release.Metadata.Uid.String())
	f.waitWithin(30*time.Second, "both workload agents have restart leases", func() bool {
		var eligible int
		f.query(`SELECT count(*) FROM release_target_states s JOIN agents a USING (org_id,target_id)
JOIN agent_progress_checkpoints c ON (c.org_id,c.agent_id,c.trust_generation,c.enrollment_generation)
    =(a.org_id,a.id,a.trust_generation,a.enrollment_generation)
WHERE s.release_id=$1 AND (c.restart_capable OR c.docker_workload_capable)
  AND c.docker_workload_lease_until>statement_timestamp()`, &eligible, release.Metadata.Uid)
		return eligible == 2
	})
	api.call(http.MethodGet, path, nil, "", http.StatusOK, &app)
	restart := api.apply(api.plan(path+"/restart/plan", r2Config{"baseGeneration": app.Metadata.Generation}))
	f.waitR4Rollout(restart.Metadata.Uid.String())

	var dockerPrepares, active int
	f.query(`SELECT count(*) FROM work_receipts
WHERE operation_id=$1 AND agent_id=$2 AND step_no=1 AND phase='Completed' AND coalesce(result_code,'')=''`,
		&dockerPrepares, restart.Metadata.Uid, r2Agent)
	f.query(`SELECT count(*) FROM release_target_states
WHERE release_id=$1 AND serving_revision_id=$2 AND applied_restart_ordinal=1`, &active, release.Metadata.Uid, revision.String())
	if dockerPrepares != 1 || active != 2 {
		t.Fatalf("Docker prepares=%d, targets with applied restart=%d", dockerPrepares, active)
	}
	d035AssertWorkloads(t, lab, engine, revision, image)
}

func d035MixedFixture(t *testing.T) (*r2Fixture, *k3sLab, *client.Client, work.Digest) {
	t.Helper()
	return d035MixedFixtureServing(t, []string{"/bin/sh", "-c", `/bin/httpd -f -p 8080 -h /data &
pid=$!
trap 'kill "$pid"; wait "$pid"; exit 0' TERM INT
wait "$pid"`})
}

// d035MixedFixtureServing is d035MixedFixture with the image command cmd. configure adjusts the fixture before its
// control-plane roles start.
func d035MixedFixtureServing(t *testing.T, cmd []string, configure ...func(*r2Fixture)) (*r2Fixture, *k3sLab, *client.Client, work.Digest) {
	t.Helper()
	namespace, gateway := os.Getenv("R3B_NAMESPACE"), os.Getenv("R3B_GATEWAY_NAMESPACE")
	if os.Getenv("CODENAME_TEST_K3S_PRODUCT") != "1" || os.Getenv("R3B_DISPOSABLE_PROFILE") != "1" || namespace == "" || gateway == "" {
		t.Skip("requires the disposable k3s gateway fixture")
	}
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	ctx, nodes := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: "cn-d035-mixed-", UnixSocket: true, SingleNode: true})
	engine := must(nodes[0].NewClient())
	t.Cleanup(func() { check(t, engine.Close()) })
	archive := saveFixture(t, ctx, engine, nodes[0].ImageID, &container.Config{
		Cmd: cmd,
		Healthcheck: &container.HealthConfig{
			Test:     []string{"CMD", "/bin/wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"},
			Interval: time.Second, Timeout: time.Second, Retries: 3,
		},
	})
	image := loadFixtureArchive(t, ctx, []node{{engine: engine}}, archive)
	d035ImportK3sImage(t, ctx, archive, image)
	f := r2Setup(t, t.Context(), buildR2Binaries(t, "../../../cmd/codename-server", "../../../cmd/codename-agent"), image)
	f.sql("UPDATE environments SET protected=false WHERE id='00000000-0000-4000-8000-0000000000a3'")
	f.removeSeedR4Slot()
	for _, step := range configure {
		step(f)
	}
	f.startConnectorEnrollmentRoles()
	human := f.restApprover(4)
	cluster, target := human.connectCluster(namespace, gateway)
	connector, agent, enrollment := human.requestConnector(cluster, target, "d035-mixed")
	human.decideConnector(agent, enrollment, http.StatusOK, "")
	if code := enrollment.exit(); code != 0 {
		t.Fatalf("connector enrollment exited %d: %s", code, enrollment.output())
	}
	f.attestEncryption(target, namespace)
	f.serveEnrolledConnector(connector, target, namespace, gateway)
	human.waitClusterVerifiedWithin(cluster, 60*time.Second)
	const kubeGroup = "00000000-0000-4000-8000-0000000001c3"
	f.sql("INSERT INTO placement_groups(org_id,id,name,runtime) VALUES($1,$2,'d035-kube','kubernetes')", r2Org, kubeGroup)
	f.sql("INSERT INTO placement_group_grants(org_id,project_id,environment_id,group_id) VALUES($1,'00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3',$2)", r2Org, kubeGroup)
	f.sql("INSERT INTO placement_group_targets(org_id,group_id,target_id,runtime) VALUES($1,$2,$3,'kubernetes')", r2Org, kubeGroup, target)
	f.waitWithin(time.Minute, "the connector's verified node inventory", func() bool {
		var found bool
		f.query("SELECT EXISTS (SELECT FROM kubernetes_node_inventory WHERE target_id=$1 AND jsonb_array_length(nodes)>0)", &found, target)
		return found
	})
	_, admin, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(t, err)
	lab := &k3sLab{r2Fixture: f, namespace: namespace, gateway: gateway, admin: admin}
	return f, lab, engine, image
}

func d035ImportK3sImage(t *testing.T, ctx context.Context, archive []byte, digest work.Digest) {
	t.Helper()
	host := must(client.New(client.FromEnv))
	defer func() { check(t, host.Close()) }()
	name := "cdn-it-" + os.Getenv("CODENAME_INTEGRATION_RUN_ID") + "-gateway-k3s"
	k3s := must(host.ContainerInspect(ctx, name, client.ContainerInspectOptions{})).Container
	if k3s.Config.Labels["codename.example/test-run"] != name {
		t.Fatal("k3s container is not owned by this fixture")
	}
	info := must(host.ExecCreate(ctx, k3s.ID, client.ExecCreateOptions{
		AttachStdin: true, AttachStdout: true, AttachStderr: true,
		Cmd: []string{"/bin/ctr", "--address", "/run/k3s/containerd/containerd.sock", "--namespace", "k8s.io",
			"images", "import", "--local", "--digests", "--base-name", fixtureRepo, "-"},
	}))
	stream := must(host.ExecAttach(ctx, info.ID, client.ExecAttachOptions{}))
	defer stream.Close()
	_, err := io.Copy(stream.Conn, bytes.NewReader(archive))
	check(t, err)
	check(t, stream.CloseWrite())
	var output bytes.Buffer
	_, err = stdcopy.StdCopy(&output, &output, stream.Reader)
	check(t, err)
	if result := must(host.ExecInspect(ctx, info.ID, client.ExecInspectOptions{})); result.ExitCode != 0 {
		t.Fatalf("k3s OCI import exited %d: %s", result.ExitCode, &output)
	}
	ref := fixtureRepo + "@sha256:" + digest.String()
	probe := must(host.ExecCreate(ctx, k3s.ID, client.ExecCreateOptions{Cmd: []string{"k3s", "crictl", "inspecti", ref}}))
	must(host.ExecStart(ctx, probe.ID, client.ExecStartOptions{}))
	if result := must(host.ExecInspect(ctx, probe.ID, client.ExecInspectOptions{})); result.ExitCode != 0 {
		t.Fatalf("k3s could not resolve imported image %s: %s", ref, &output)
	}
}

func d035MixedApplication(api r4REST, image work.Digest) (server.Application, string) {
	f := api.f
	spec := r2Config{
		"source": r2Config{"image": fixtureRepo + ":fixture"},
		"services": r2Config{"web": r2Config{"type": "web", "availability": "replicated",
			"ports": []r2Config{{"name": "http", "port": 8080, "protocol": "http"}}}},
		"placements": []r2Config{
			{"name": "docker", "service": "web", "groupRef": "00000000-0000-4000-8000-0000000000e3", "replicas": 1,
				"rollout": r2Config{"minReadySeconds": 20}},
			{"name": "kube", "service": "web", "groupRef": "00000000-0000-4000-8000-0000000001c3", "replicas": 1},
		},
	}
	body := r2Config{"documents": []r2Config{{"apiVersion": "codename.example/v1alpha1", "kind": "Application",
		"metadata": r2Config{"name": "d035-mixed"}, "spec": spec}}}
	var diff struct{ BaseGenerations map[string]int }
	api.call(http.MethodPost, r4RESTEnv+"/spec/diff", body, "", 200, &diff)
	body["baseGenerations"] = diff.BaseGenerations
	api.apply(api.plan(r4RESTEnv+"/spec/plan", body))
	var appID string
	f.query("SELECT id::text FROM applications WHERE name='d035-mixed'", &appID)
	// Fix the release order before either placement has ever been deployed.
	f.sql(`UPDATE placements SET id=CASE WHEN name='kube' THEN $2::uuid ELSE $3::uuid END WHERE application_id=$1`,
		appID, d035KPlacement, d035DPlacement)
	path := r4RESTEnv + "/applications/" + appID
	var app server.Application
	api.call(http.MethodGet, path, nil, "", 200, &app)
	api.apply(api.plan(path+"/artifacts/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "digest": "sha256:" + image.String(), "registryRef": d035Registry,
	}))
	return app, path
}

func d035AssertWorkloads(t *testing.T, lab *k3sLab, engine *client.Client, revision work.ID, image work.Digest) {
	t.Helper()
	docker := 0
	for _, node := range r4WorkloadContainers(t, engine) {
		if node.Labels[k3sRevision] == revision.String() && node.State == container.StateRunning && strings.Contains(node.Image, image.String()) {
			docker++
		}
	}
	pods := must(lab.admin.CoreV1().Pods(lab.namespace).List(lab.ctx, meta.ListOptions{LabelSelector: k3sRevision + "=" + revision.String()}))
	if docker != 1 || len(pods.Items) != 1 || len(pods.Items[0].Status.ContainerStatuses) != 1 ||
		!pods.Items[0].Status.ContainerStatuses[0].Ready || pods.Items[0].Spec.Containers[0].Image != fixtureRepo+"@sha256:"+image.String() {
		t.Fatalf("serving workloads for %s: Docker=%d Kubernetes=%d", revision, docker, len(pods.Items))
	}
}
