//go:build linux && deploy && integration

package e2e

import (
	"crypto/rand"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/testkit"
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

func runDeployCases(t *testing.T, s *fullStack, own, victim *deployTenant, spare testkit.DinDNode) {
	t.Helper()
	own.deploySecret(t)
	victim.deploySecret(t)
	reader := caller{"reader", s.ownerToken(patBody()), s.api}
	plane := &controlPlane{admin: s.admin, ctx: s.ctx, t: t, installation: s.installation}
	// Keep snapshots focused on workload mutations, credentials and authority. Live agent heartbeats are expected.
	tables := []string{"applications", "artifact_submissions", "assignments", "operations", "placement_groups",
		"placements", "registry_accounts", "release_target_states", "releases", "revisions", "secret_payloads",
		"secret_refs", "secret_versions", "servers", "targets"}
	h := &runtimeHarness{s: s, plane: plane, tables: tables, own: own.node, spare: spare,
		victim: &victimTenant{s: s, org: victim.stack.org, server: victim.node.server.String(),
			target: victim.node.target.String(), node: victim.node}}
	t.Run("E2E-25", func(t *testing.T) {
		for _, tc := range deployCases(own, victim, reader) {
			t.Run(tc.id, func(t *testing.T) {
				t.Run("v0.1 런타임", func(t *testing.T) {
					tc.control(t)
					h.sessionAlive(t)
					before := h.observe(t)
					tc.denied(t)
					if changes := before.changes(h.observe(t)); len(changes) != 0 {
						t.Errorf("refused operations changed %v", changes)
					}
					if leaks := s.leakedCanaries(t); len(leaks) != 0 {
						t.Errorf("credentials leaked: %v", leaks)
					}
					h.sessionAlive(t)
					if !victim.node.session.running() {
						t.Fatal("the victim workload session ended")
					}
					t.Log("거부 뒤 발급·세 엔진·두 배포·피해 조직 비밀 불변, 자격 노출 0")
				})
			})
		}
	})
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
