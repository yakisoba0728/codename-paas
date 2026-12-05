//go:build linux && deploy && integration

package e2e

import (
	"crypto/rand"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/client"
)

func (r *deployTenant) deploySecret(t *testing.T) {
	t.Helper()
	secret := rand.Text()
	r.stack.canary("runtime secret", []byte(secret))
	r.stack.planApply(t, r.orgPath()+"/secret-refs/value/plan", map[string]any{
		"key": "RC_RUNTIME", "purpose": "runtime", "value": secret, "baseGeneration": 0,
	})
	require(t, r.stack.admin.QueryRow(r.stack.ctx, `SELECT id::text FROM codename.secret_refs
WHERE org_id=$1 AND secret_key='RC_RUNTIME'`, r.stack.org).Scan(&r.secret))
}

type deployCase struct {
	id              string
	control, denied func(*testing.T)
}

// recorded holds, per running cell, a control that must run after the runner has recorded the refusal's unchanged
// state, because it changes that state itself.
var recorded sync.Map

// afterRecord registers control to run once the cell's unchanged state and effect lines are recorded.
func afterRecord(t *testing.T, control func(*testing.T)) { recorded.Store(t, control) }

func runDeployCases(t *testing.T, s *fullStack, own, victim *deployTenant, spare testkit.DinDNode) {
	t.Helper()
	own.deploySecret(t)
	victim.deploySecret(t)
	reader := caller{"reader", s.ownerToken(patBody()), s.api}
	plane := &controlPlane{admin: s.admin, ctx: s.ctx, t: t, installation: s.installation}
	// Keep snapshots focused on workload mutations, credentials and authority. Live agent heartbeats are expected.
	tables := []string{"applications", "artifact_submissions", "assignments", "operations", "placement_groups",
		"placements", "change_plans", "registry_accounts", "release_target_states", "releases", "revisions", "routes", "secret_payloads",
		"secret_refs", "secret_versions", "servers", "targets"}
	h := &runtimeHarness{s: s, plane: plane, tables: tables, own: own.node, spare: spare,
		victim: &victimTenant{s: s, org: victim.stack.org, server: victim.node.server.String(),
			target: victim.node.target.String(), node: victim.node}}
	deployments := deployCases(own, victim, reader)
	for _, suite := range []struct {
		name  string
		cases []deployCase
	}{
		{"E2E-25", deployments},
		{"CH-03", delayedDeployCases(own, victim, reader)},
		{"CT-POL-01", append(deployedPolicyCases(own), deployedInputCases(own)...)},
		{"CT-UNSUP-01", deployedUnsupportedCases(own, deployments)},
		{"CT-GEN-01", deployedGenerationCases(own, victim)},
		{"CT-VOL-01", deployedSpoolCases(own)},
	} {
		t.Run(suite.name, func(t *testing.T) {
			for _, tc := range suite.cases {
				t.Run(tc.id+"/v0.1 런타임", func(t *testing.T) {
					tc.control(t)
					h.sessionAlive(t)
					before := h.observe(t)
					files := deployedFiles(t, own.node)
					tc.denied(t)
					written := deployedFiles(t, own.node)
					if !slices.Equal(files, written) {
						t.Fatal("a rejected request changed paths in the workload container writable layer")
					}
					after := h.observe(t)
					if changes := before.changes(after); len(changes) != 0 {
						t.Fatalf("refused operations changed %v", changes)
					}
					if leaks := s.leakedCanaries(t); len(leaks) != 0 {
						t.Fatalf("credentials leaked: %v", leaks)
					}
					h.sessionAlive(t)
					if !victim.node.session.running() {
						t.Fatal("the victim workload session ended")
					}
					if t.Failed() {
						return
					}
					t.Log(dispatchLine(before.issued, after.issued))
					t.Log(effectLine([]any{before, files}, []any{after.asserted(before), written},
						"거부 뒤 발급·세 엔진·두 배포·자기 컨테이너의 쓰기 계층 경로·피해 조직 비밀 불변, 자격 노출 0"))
					if control, ok := recorded.LoadAndDelete(t); ok {
						control.(func(*testing.T))(t)
					}
				})
			}
		})
	}
}

func deployedFiles(t *testing.T, n *stackNode) []string {
	t.Helper()
	engine, err := n.daemon.NewClient()
	require(t, err)
	defer func() { require(t, engine.Close()) }()
	containers, err := engine.ContainerList(t.Context(), client.ContainerListOptions{})
	require(t, err)
	if len(containers.Items) == 0 {
		t.Fatal("the control node has no running containers")
	}
	var paths []string
	for _, item := range containers.Items {
		diff, err := engine.ContainerDiff(t.Context(), item.ID, client.ContainerDiffOptions{})
		require(t, err)
		for _, file := range diff.Changes {
			paths = append(paths, item.ID+" "+strconv.Itoa(int(file.Kind))+" "+file.Path)
		}
	}
	slices.Sort(paths)
	return paths
}

func deployCases(own, victim *deployTenant, reader caller) []deployCase {
	owner := own.owner
	crossed := strings.Replace(victim.environment, victim.orgPath(), own.orgPath(), 1)
	ownRestart, victimRestart := own.appPath()+"/restart/plan", victim.appPath()+"/restart/plan"
	ownRestartBody := with(restartPlan("web"), map[string]any{"baseGeneration": own.generation})
	victimRestartBody := with(restartPlan("web"), map[string]any{"baseGeneration": victim.generation})
	ownBindBody := with(bindPlan(own.application, "web"), map[string]any{"baseGeneration": own.generation})
	victimBindBody := with(bindPlan(victim.application, "web"), map[string]any{"baseGeneration": victim.generation})
	ownServer, victimServer := own.node.server.String(), victim.node.server.String()
	ownArtifact := own.environment + "/artifacts?applicationRef=" + url.QueryEscape(own.application)
	victimArtifact := victim.environment + "/artifacts?applicationRef=" + url.QueryEscape(victim.application)
	ownSecret := own.orgPath() + "/secret-refs/" + own.secret
	victimSecret := victim.orgPath() + "/secret-refs/" + victim.secret
	bundleName := "r2-bundle-app"
	bundle := map[string]any{"apiVersion": "codename.example/v1alpha1", "kind": "Application",
		"metadata": map[string]string{"name": bundleName}, "spec": own.appSpec()}
	return []deployCase{
		{"GHSA-fcgq-jjfg-hrhj", func(t *testing.T) {
			allowed(t, owner.plan(t, "restart own running workload", ownRestart, ownRestartBody), http.StatusCreated)
		}, func(t *testing.T) {
			hidden(t, owner.plan(t, "restart victim workload", victimRestart, victimRestartBody))
			hidden(t, owner.plan(t, "restart victim workload under the own organization",
				crossed+"/applications/"+victim.application+"/restart/plan", victimRestartBody))
			hidden(t, owner.plan(t, "use a victim placement for restart", ownRestart,
				with(ownRestartBody, map[string]any{"placementRef": victim.placement})))
		}},
		{"GHSA-jj6h-388v-9rwm", func(t *testing.T) {
			allowed(t, owner.plan(t, "plan a group with the own enrolled server", own.orgPath()+"/placement-groups/plan",
				groupPlan("r2-own-group", ownServer)), http.StatusCreated)
		}, func(t *testing.T) {
			path := own.orgPath() + "/placement-groups/plan"
			hidden(t, owner.plan(t, "plan a group with the victim enrolled server", path, groupPlan("r2-foreign-group", victimServer)))
			hidden(t, owner.plan(t, "edit the victim enrolled server", victim.orgPath()+"/servers/"+victimServer+"/edit/plan",
				serverPlan("r2-foreign-server")))
		}},
		{"GHSA-xmmr-fhf3-cwwj", func(t *testing.T) {
			allowed(t, owner.plan(t, "route to the own deployed application", own.environment+"/routes/plan",
				deployRoute(own.application, own.group)), http.StatusCreated)
		}, func(t *testing.T) {
			hidden(t, owner.plan(t, "route to the victim application", own.environment+"/routes/plan",
				deployRoute(victim.application, own.group)))
			hidden(t, owner.plan(t, "route through the victim group", own.environment+"/routes/plan",
				deployRoute(own.application, victim.group)))
		}},
		{"GHSA-wx75-vxph-2m2f", func(t *testing.T) {
			allowed(t, owner.get(t, "read the own deployed OCI artifacts", ownArtifact), http.StatusOK)
		}, func(t *testing.T) {
			hidden(t, owner.get(t, "read victim deployed OCI artifacts", victimArtifact))
			hidden(t, owner.get(t, "read victim OCI artifacts under the own environment",
				own.environment+"/artifacts?applicationRef="+url.QueryEscape(victim.application)))
			hidden(t, owner.get(t, "read victim workload application", victim.appPath()))
		}},
		{"GHSA-9889-w3j8-rm22", func(t *testing.T) {
			allowed(t, owner.get(t, "read own secret metadata", ownSecret), http.StatusOK)
			allowed(t, owner.plan(t, "bind own secret to own workload", ownSecret+"/bind/plan",
				ownBindBody), http.StatusCreated)
		}, func(t *testing.T) {
			hidden(t, owner.get(t, "read victim secret metadata", victimSecret))
			hidden(t, owner.plan(t, "bind victim secret", victimSecret+"/bind/plan", victimBindBody))
			hidden(t, owner.plan(t, "bind own secret to victim workload", ownSecret+"/bind/plan", victimBindBody))
		}},
		{"GHSA-qwxj-qch7-whpc", func(t *testing.T) {
			allowed(t, reader.get(t, "read own server as inventory PAT", own.orgPath()+"/servers/"+ownServer), http.StatusOK)
		}, func(t *testing.T) {
			hidden(t, reader.get(t, "read victim server as inventory PAT", victim.orgPath()+"/servers/"+victimServer))
			hidden(t, reader.get(t, "read secret metadata as inventory PAT", ownSecret))
			hidden(t, reader.plan(t, "restart own workload as inventory PAT", ownRestart, ownRestartBody))
		}},
		{"GHSA-ggrr-wrvr-x83v", func(t *testing.T) {
			allowed(t, owner.get(t, "export own deployment spec", own.environment+"/spec/export"), http.StatusOK)
			allowed(t, owner.plan(t, "map the OCI bundle to the own group", own.environment+"/imports/bundle/plan",
				mappedApplicationBundle(bundle, bundleName, own.group, own.group)), http.StatusCreated)
		}, func(t *testing.T) {
			hidden(t, owner.get(t, "export victim deployment spec", victim.environment+"/spec/export"))
			hidden(t, owner.plan(t, "map the OCI bundle to the victim group", own.environment+"/imports/bundle/plan",
				mappedApplicationBundle(bundle, bundleName, own.group, victim.group)))
		}},
		{"GHSA-j395-3pqh-9r5g", func(t *testing.T) {
			allowed(t, owner.send(t, "explain own running placement", http.MethodPost, own.environment+"/placement/explain",
				explain(own.application, own.group), nil), http.StatusOK)
		}, func(t *testing.T) {
			path := own.environment + "/placement/explain"
			hidden(t, owner.send(t, "explain placement on victim group", http.MethodPost, path,
				explain(own.application, victim.group), nil))
			hidden(t, owner.send(t, "explain placement pinned to victim server", http.MethodPost, path,
				with(explain(own.application, own.group), map[string]any{"scheduling": map[string]any{"serverRef": victimServer}}), nil))
		}},
		{"GHSA-2jv8-39rp-cqqr", func(t *testing.T) {
			allowed(t, owner.get(t, "read own deployed application", own.appPath()), http.StatusOK)
		}, func(t *testing.T) {
			anonymous := caller{"anonymous", "", owner.api}
			headers := idempotent()
			headers["X-Forwarded-Client-Cert"] = "Subject=CN=" + own.node.agent.String()
			headers["X-Codename-Target"] = own.node.target.String()
			unauthenticated(t, anonymous.send(t, "restart request with forwarded agent identity",
				http.MethodPost, ownRestart, ownRestartBody, headers))
		}},
	}
}

func deployRoute(application, group string) map[string]any {
	name := fresh("rc-route")
	return map[string]any{"name": name, "baseGeneration": 0, "spec": map[string]any{
		"host": name + ".rc.example.test", "applicationRef": application, "service": "web", "port": "http",
		"exposure": map[string]any{"mode": "edge"}, "dns": map[string]any{"mode": "manual"},
		"routing": map[string]any{"mode": "single", "groupRefs": []string{group}},
	}}
}

func delayedDeployCases(own, victim *deployTenant, reader caller) []deployCase {
	owner := own.owner
	ownOperation := func(t *testing.T) {
		allowed(t, owner.get(t, "read the completed deployment", own.operation), http.StatusOK)
	}
	ownLogs := func(t *testing.T) {
		allowed(t, owner.get(t, "read scoped logs of the own deployed application", own.appPath()+"/logs"), http.StatusOK)
	}
	denyTerminal := func(t *testing.T, method, suffix string) {
		paths := catalogLacks(t, "unscoped terminal sessions", []string{"exec", "terminal", "attach", "tty"})
		t.Logf("checked %d published paths for terminal operations", paths)
		hidden(t, owner.send(t, "unsupported terminal capability", method, own.appPath()+suffix, nil, nil))
	}
	schedule := func(t *testing.T, method, path string) {
		paths := catalogLacks(t, "scheduled workload jobs", []string{"schedule", "schedules", "cron", "jobs"})
		t.Logf("checked %d published paths for workload scheduling", paths)
		hidden(t, owner.send(t, "unsupported workload scheduling", method, path, map[string]any{}, idempotent()))
	}
	validate := func(t *testing.T, kind string, spec map[string]any) {
		t.Helper()
		doc := map[string]any{"kind": kind, "apiVersion": "codename.example/v1alpha1",
			"metadata": map[string]any{"name": fresh("rc-decl")}, "spec": spec}
		invalid(t, owner.send(t, "reject a declaration for an unsupported workload operation", http.MethodPost,
			own.environment+"/spec/validate", documents(doc), nil))
	}
	var reviewedRestart apiReply
	return []deployCase{
		{"GHSA-7wmr-57mg-h5q6", func(t *testing.T) {
			reviewedRestart = owner.plan(t, "review a restart of the own deployed service", own.appPath()+"/restart/plan",
				with(restartPlan("web"), generation(int(own.generation))))
		}, func(t *testing.T) {
			var approved struct {
				Metadata struct{ UID string }
			}
			decode(t, reviewedRestart, http.StatusCreated, "reviewed restart plan", &approved)
			headers := idempotent()
			headers["If-Match"] = reviewedRestart.etag
			hidden(t, reader.send(t, "refuse applying the reviewed restart as a reader", http.MethodPost,
				"/api/v1/change-plans/"+approved.Metadata.UID+"/apply", map[string]any{}, headers))
			schedule(t, http.MethodPost, own.environment+"/schedules/plan")
		}},
		{"GHSA-r89g-h7x9-phr2", ownOperation, func(t *testing.T) {
			schedule(t, http.MethodPost, own.orgPath()+"/schedules/"+newUUID(t)+"/run")
		}},
		{"GHSA-22pq-hhxw-773w", ownOperation, func(t *testing.T) {
			spec := own.appSpec()
			webService(spec)["command"] = []string{"fixture-command"}
			validate(t, "Application", spec)
			schedule(t, http.MethodPost, own.orgPath()+"/cron/run")
		}},
		{"GHSA-72vm-7pc2-x95w", ownOperation, func(t *testing.T) {
			validate(t, "CronJob", map[string]any{"schedule": "*/5 * * * *"})
			schedule(t, http.MethodPost, own.environment+"/schedules/plan")
		}},
		{"GHSA-wcp5-g62q-jfr9", func(t *testing.T) {
			allowed(t, owner.get(t, "export the own deployed environment", own.environment+"/spec/export"), http.StatusOK)
		}, func(t *testing.T) {
			paths := catalogLacks(t, "file upload and extraction", []string{"upload", "uploads", "file", "files", "extract"})
			t.Logf("checked %d published paths for file upload and extraction", paths)
			hidden(t, owner.send(t, "reject a file upload plan", http.MethodPost, own.appPath()+"/uploads/plan",
				map[string]any{}, idempotent()))
		}},
		{"GHSA-vx6x-6559-x35r", ownOperation, func(t *testing.T) {
			denyTerminal(t, http.MethodPost, "/exec")
			hidden(t, owner.get(t, "stream the victim operation", victim.operation+"/stream"))
		}},
		{"GHSA-r73h-qr3p-hf7f", ownOperation, func(t *testing.T) {
			malformed(t, owner.get(t, "reject a non-UUID release ID", own.appPath()+"/releases/not-a-uuid"))
			hidden(t, owner.get(t, "stream the victim operation", victim.operation+"/stream"))
			refused(t, owner.get(t, "reject an unknown stream cursor", own.operation+"/stream?cursor="+rand32()),
				http.StatusBadRequest, "E-REQ-002")
		}},
		{"GHSA-wmqj-wr9q-327p", ownLogs, func(t *testing.T) {
			hidden(t, owner.get(t, "read victim workload logs", victim.appPath()+"/logs"))
			hidden(t, owner.get(t, "read logs by direct container name", own.appPath()+"/containers/web-1/logs"))
			refused(t, owner.get(t, "reject an unknown log cursor", own.appPath()+"/logs?cursor="+rand32()),
				http.StatusBadRequest, "E-REQ-002")
		}},
		{"GHSA-87rx-r765-9c93", ownOperation, func(t *testing.T) {
			paths := catalogLacks(t, "unscoped runtime statistics", []string{"stats", "metrics", "top"})
			t.Logf("checked %d published paths for runtime statistics", paths)
			hidden(t, owner.get(t, "runtime statistics are unavailable", own.appPath()+"/stats"))
			hidden(t, owner.get(t, "read the victim deployment", victim.operation))
		}},
		{"GHSA-8m32-h7qx-8r79", func(t *testing.T) {
			allowed(t, owner.plan(t, "restart the own deployed service", own.appPath()+"/restart/plan",
				with(restartPlan("web"), generation(int(own.generation)))), http.StatusCreated)
		}, func(t *testing.T) {
			hidden(t, owner.plan(t, "restart a victim deployed service", victim.appPath()+"/restart/plan",
				with(restartPlan("web"), generation(int(victim.generation)))))
			hidden(t, owner.plan(t, "restart an unknown service", own.appPath()+"/restart/plan",
				with(restartPlan("unknown"), generation(int(own.generation)))))
		}},
		{"GHSA-mw6q-2hmg-mhxv", ownOperation, func(t *testing.T) {
			denyTerminal(t, http.MethodPost, "/terminal/tickets")
			hidden(t, reader.get(t, "read a victim operation as inventory PAT", victim.operation))
		}},
	}
}
