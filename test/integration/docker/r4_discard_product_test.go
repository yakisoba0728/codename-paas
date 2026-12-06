//go:build integration

package docker_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/api/types/container"
)

// A candidate that never opens its approved port fails its readiness window.
// The same rollout retires it on the node through the signer before it ends
// Failed, and the instance that served keeps serving.
func TestR4ProductDiscardsFailedCandidate(t *testing.T) {
	// The readiness window runs out two minutes after the candidate starts.
	testkit.WithLiveTimeout(t, 8*time.Minute)
	closed := &container.Config{Cmd: []string{"/bin/httpd", "-f", "-p", "8081", "-h", "/data"}}
	f, _, engine, first, _, extra := startR4DockerImages(t, false, false, closed)
	unready := extra[0]

	api, intake, key := f.startR4REST(first, unready)
	const minReadySeconds = 2
	app := api.declareApplication("r4-docker-discard", minReadySeconds)
	appID := work.ID(app.Metadata.Uid).String()
	appPath := r4RESTEnv + "/applications/" + appID
	f.seedR4EdgeRoute(appID, r4EdgeRoute, r4EdgeHost)
	var placement string
	f.query("SELECT id::text FROM placements WHERE application_id=$1", &placement, appID)

	served, servedRev := api.deploy(app, intake, key, first)
	servedDeploy := work.ID(served.Metadata.Uid).String()
	f.waitR4Rollout(servedDeploy)
	f.assertR4Serving(engine, appID, placement, servedDeploy, servedRev.String(), first)

	api.call(http.MethodGet, appPath, nil, "", http.StatusOK, &app)
	failed, candidate := api.deploy(app, intake, key, unready)
	failedDeploy := work.ID(failed.Metadata.Uid).String()
	f.waitR4Phase(failedDeploy, "Failed", 4*time.Minute)

	retired := f.r4Retirements(failedDeploy)
	if len(retired) != 1 || retired[0] != (r4Retirement{Revision: candidate.String(), Drain: r4DrainSeconds}) {
		t.Fatalf("the failed rollout must retire only its own candidate %s: %v", candidate, retired)
	}
	running := r4WorkloadContainers(t, engine)
	if len(running) != 1 || running[0].Labels["codename.example/revision"] != servedRev.String() ||
		running[0].State != container.StateRunning {
		t.Fatalf("the node must keep only the serving revision %s: %+v", servedRev, running)
	}
	var active, healthy string
	f.query("SELECT active_revision_id::text FROM release_placement_states WHERE placement_id=$1", &active, placement)
	f.query("SELECT last_healthy_revision_id::text FROM release_placement_states WHERE placement_id=$1", &healthy, placement)
	if active != servedRev.String() || healthy != servedRev.String() {
		t.Fatalf("the discard moved the placement: active=%s healthy=%s", active, healthy)
	}
	var operation server.Operation
	api.call(http.MethodGet, "/api/v1/operations/"+failedDeploy, nil, "", http.StatusOK, &operation)
	if operation.Status == nil || operation.Status.Phase != "Failed" {
		t.Fatalf("the discarded rollout must end Failed: %+v", operation.Status)
	}
}
