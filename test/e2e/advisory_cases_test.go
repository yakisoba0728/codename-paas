//go:build linux && integration

package e2e

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const v01ControlPlane = "v0.1 CP"

type step = func(t *testing.T, h *advisoryHarness)

// advisorySuites lists the control-plane cells of the Critical advisories the RC ledger binds to E2E and CH suites.
// The subtest path TestCriticalAdvisories/<suite>/<advisory>/v0.1_CP is the registration key in
// test/security/rc/cases.json. The runtime cells of the same advisories need the worker, gateway, signer and agent
// loops and are not bound here.
func advisorySuites() []advisorySuite {
	return []advisorySuite{
		{"E2E-25", v01ControlPlane, tenantCases()},
		{"E2E-13", v01ControlPlane, backupCases()},
		{"E2E-03", v01ControlPlane, sourceCases()},
		{"E2E-02", v01ControlPlane, fleetCases()},
		{"E2E-06", v01ControlPlane, buildCases()},
		{"E2E-01", v01ControlPlane, onboardingCases()},
		{"CH-03", v01ControlPlane, delayedWorkCases()},
		{"CH-11", v01ControlPlane, credentialCases()},
		{"CH-17", v01ControlPlane, egressCases()},
		{"UI-12", v01ControlPlane, managementCases()},
	}
}

func invalid(t *testing.T, reply apiReply) {
	t.Helper()
	refused(t, reply, http.StatusUnprocessableEntity, "E-REQ-006")
}

func malformed(t *testing.T, reply apiReply) {
	t.Helper()
	refused(t, reply, http.StatusBadRequest, "E-REQ-001")
}

func unauthenticated(t *testing.T, reply apiReply) {
	t.Helper()
	refused(t, reply, http.StatusUnauthorized, "E-AUTH-001")
}

// alike requires one refusal for a request naming another tenant's resource and for its twin naming nothing or the
// caller's own resource, so the answer does not tell whether the foreign resource exists. A valid credential on
// another organization's path is such a request: it is answered as if the organization did not exist.
func alike(t *testing.T, foreign, twin apiReply, status int, code string) {
	t.Helper()
	refused(t, foreign, status, code)
	refused(t, twin, status, code)
}

// elsewhere is path with the victim organization replaced by one that does not exist.
func (h *advisoryHarness) elsewhere(t *testing.T, path string) string {
	t.Helper()
	return strings.Replace(path, h.victim.Org, newUUID(t), 1)
}

// fresh is a resource name no seeded row uses.
func fresh(prefix string) string { return prefix + "-" + strings.ToLower(rand.Text()[:12]) }

// forgedProof has the shape of a step-up proof the API never issued.
func forgedProof() string { return (rand.Text() + rand.Text())[:43] }

func staleDigest() string { return `"sha256:` + strings.Repeat("0", 64) + `"` }

// page requires a readable list that names own and none of foreign.
func page(t *testing.T, reply apiReply, own string, foreign ...string) {
	t.Helper()
	allowed(t, reply, http.StatusOK)
	if own != "" && !bytes.Contains(reply.body, []byte(own)) {
		t.Errorf("%s %s: the list misses the caller's own %s", reply.method, redacted(reply.path), redacted(own))
	}
	for _, value := range foreign {
		if bytes.Contains(reply.body, []byte(value)) {
			t.Errorf("%s %s: the list names a victim resource %s", reply.method, redacted(reply.path), redacted(value))
		}
	}
}

// ownerReads is the success control of a read the attack then aims at another tenant.
func ownerReads(label string, path func(h *advisoryHarness) string) step {
	return func(t *testing.T, h *advisoryHarness) {
		t.Helper()
		allowed(t, h.as("owner").get(t, label, path(h)), http.StatusOK)
	}
}

// ownerPlans is the success control of a plan request the attack then repeats with a foreign reference.
func ownerPlans(label string, path func(h *advisoryHarness) string, body func(h *advisoryHarness) any) step {
	return func(t *testing.T, h *advisoryHarness) {
		t.Helper()
		reply := h.as("owner").plan(t, label, path(h), body(h))
		allowed(t, reply, http.StatusCreated)
		h.memoPlan(reply)
	}
}

// memoPlan keeps the ID and digest of a plan a control created for the attack that follows.
func (h *advisoryHarness) memoPlan(reply apiReply) {
	var plan struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	if reply.status == http.StatusCreated && json.Unmarshal(reply.body, &plan) == nil {
		h.memo["plan"], h.memo["etag"] = plan.Metadata.UID, reply.etag
	}
}

// restartOwn restarts the application whose active revision serves Ready on a restart-capable target.
func restartOwn(h *advisoryHarness) string { return appPath(h.own, h.own.Served) + "/restart/plan" }

func restartVictim(h *advisoryHarness) string {
	return appPath(h.victim, h.victim.Served) + "/restart/plan"
}

func ownGroup(h *advisoryHarness) any { return groupPlan(fresh("rc-group"), h.own.App.Server) }

func explain(app, group string) map[string]any {
	return map[string]any{"applicationRef": app, "service": "web", "groupRef": group, "replicas": 1}
}

func deployRevision(revision string) map[string]any {
	return map[string]any{"baseGeneration": 1, "revisionRef": revision}
}

func patBody() map[string]any {
	return map[string]any{"kind": "pat", "scopes": []string{"inventory:read"}, "ttlSeconds": tokenTTL}
}

func (h *advisoryHarness) route(name, app, service, group string) map[string]any {
	return map[string]any{"apiVersion": "codename.example/v1alpha1", "kind": "Route", "metadata": map[string]any{"name": name},
		"spec": map[string]any{"host": name + ".rc.example.test", "applicationRef": app, "service": service, "port": "http",
			"exposure": map[string]any{"mode": "edge"}, "dns": map[string]any{"mode": "manual"},
			"routing": map[string]any{"mode": "single", "groupRefs": []string{group}}}}
}

func withSpec(base map[string]any, extra map[string]any) map[string]any {
	spec, _ := base["spec"].(map[string]any)
	return with(base, map[string]any{"spec": with(spec, extra)})
}

// routePlan is the planRouteSet body for a route document reviewed against generation base.
func routePlan(route map[string]any, base int) map[string]any {
	metadata, _ := route["metadata"].(map[string]any)
	return map[string]any{"name": metadata["name"], "spec": route["spec"], "baseGeneration": base}
}

// routeOwnership is the attack of the E2E-25 cell of GHSA-xmmr-fhf3-cwwj. A route plan reaches only the caller's
// organization, environment, applications and placement groups, the seeded route keeps its host, and a plan names the
// generation it was reviewed against. Route verification and spec plans keep the same boundaries.
func (h *advisoryHarness) routeOwnership(t *testing.T) {
	t.Helper()
	owner, own, victim := h.as("owner"), h.own, h.victim
	path := envPath(own) + "/routes/plan"
	plan := func(app, service, group string) map[string]any {
		return routePlan(h.route(fresh("rc-route"), app, service, group), 0)
	}
	alike(t, owner.plan(t, "route to a victim application", path, plan(victim.App.ID, "web", own.App.Group)),
		owner.plan(t, "route to a missing application", path, plan(newUUID(t), "web", own.App.Group)),
		http.StatusNotFound, "E-RES-001")
	alike(t, owner.plan(t, "route through a victim placement group", path, plan(own.App.ID, "web", victim.App.Group)),
		owner.plan(t, "route through a missing placement group", path, plan(own.App.ID, "web", newUUID(t))),
		http.StatusNotFound, "E-RES-001")
	hidden(t, owner.plan(t, "route in a victim environment", envPath(victim)+"/routes/plan", plan(victim.App.ID, "web", victim.App.Group)))
	hidden(t, owner.plan(t, "route in a victim environment under the own organization", h.crossedEnv()+"/routes/plan",
		plan(victim.App.ID, "web", victim.App.Group)))
	invalid(t, owner.plan(t, "route whose service carries a command", path, plan(own.App.ID, "web;id", own.App.Group)))
	// The seeded route is named "<label>-route". Moving it to the host the victim's route holds is refused.
	moved := withSpec(h.route("own-route", own.App.ID, "web", own.App.Group), map[string]any{"host": victim.Host})
	refused(t, owner.plan(t, "move the own route to the victim's host", path, routePlan(moved, 0)),
		http.StatusUnprocessableEntity, "E-ROUTE-002")
	refused(t, owner.plan(t, "route reviewed against a generation it does not have", path,
		routePlan(h.route(fresh("rc-route"), own.App.ID, "web", own.App.Group), 7)), http.StatusConflict, "E-PLAN-003")
	hidden(t, owner.send(t, "verify a victim route", http.MethodPost, envPath(victim)+"/routes/"+victim.Route+"/verify", map[string]any{}, nil))
	hidden(t, owner.send(t, "verify a victim route under the own organization", http.MethodPost,
		h.crossedEnv()+"/routes/"+victim.Route+"/verify", map[string]any{}, nil))
	invalid(t, owner.send(t, "validate a route whose service carries a command", http.MethodPost, envPath(own)+"/spec/validate",
		documents(h.route(fresh("rc-route"), own.App.ID, "web;id", own.App.Group)), nil))
	// v0.1 takes no route through a spec plan, so a route to a victim application gets the answer a route to the
	// caller's own application gets.
	alike(t, owner.plan(t, "spec route to a victim application", envPath(own)+"/spec/plan",
		map[string]any{"documents": []any{h.route(fresh("rc-route"), victim.App.ID, "web", own.App.Group)}, "baseGenerations": map[string]any{}}),
		owner.plan(t, "spec route to the own application", envPath(own)+"/spec/plan",
			map[string]any{"documents": []any{h.route(fresh("rc-route"), own.App.ID, "web", own.App.Group)}, "baseGenerations": map[string]any{}}),
		http.StatusUnprocessableEntity, "E-ROUTE-002")
}

// tenantCases are the E2E-25 bindings: the organization, project and target authorization of every exposed read and
// plan, exercised by an organization admin, a project-scoped AI token and an inventory-reading PAT against a second
// organization of the same installation.
func tenantCases() []advisoryCase {
	return []advisoryCase{
		{"GHSA-fcgq-jjfg-hrhj", ownerPlans("restart the own service", restartOwn, func(*advisoryHarness) any { return restartPlan("web") }),
			func(t *testing.T, h *advisoryHarness) {
				owner, ai, victim := h.as("owner"), h.as("ai"), h.victim
				hidden(t, owner.plan(t, "restart a victim service", restartVictim(h), restartPlan("web")))
				hidden(t, owner.plan(t, "restart a victim service under the own organization",
					h.crossedEnv()+"/applications/"+victim.Served.ID+"/restart/plan", restartPlan("web")))
				hidden(t, owner.plan(t, "delete a victim application", appPath(victim, victim.App)+"/delete/plan", generation(1)))
				alike(t, ai.plan(t, "AI restarts a victim service", restartVictim(h), restartPlan("web")),
					ai.plan(t, "AI restarts a service of an organization that does not exist", h.elsewhere(t, restartVictim(h)), restartPlan("web")),
					http.StatusNotFound, "E-RES-001")
				invalid(t, owner.plan(t, "service name carrying a command", restartOwn(h), restartPlan("web;id")))
				invalid(t, owner.plan(t, "restart with a command", restartOwn(h), with(restartPlan("web"),
					map[string]any{"command": []string{"sh", "-c", "id"}})))
				alike(t, owner.plan(t, "restart a victim placement", restartOwn(h),
					with(restartPlan("web"), map[string]any{"placementRef": victim.Served.Placement})),
					owner.plan(t, "restart a placement that does not exist", restartOwn(h),
						with(restartPlan("web"), map[string]any{"placementRef": newUUID(t)})),
					http.StatusNotFound, "E-RES-001")
			}},
		{"GHSA-56qv-89fq-3h2q", ownerReads("own backup destination", func(h *advisoryHarness) string {
			return "/api/v1/backup-destinations/" + h.own.Destination
		}), func(t *testing.T, h *advisoryHarness) {
			owner, own, victim := h.as("owner"), h.own, h.victim
			hidden(t, owner.get(t, "victim backup destination", "/api/v1/backup-destinations/"+victim.Destination))
			hidden(t, owner.send(t, "verify a victim backup destination", http.MethodPost,
				"/api/v1/backup-destinations/"+victim.Destination+"/verify", map[string]any{}, nil))
			hidden(t, owner.plan(t, "policy writing to a victim destination", "/api/v1/backup-policies/plan",
				policyPlan(fresh("rc-policy"), h.ready.Installation, victim.Destination)))
			page(t, owner.get(t, "list backup destinations", "/api/v1/backup-destinations"), own.Destination, victim.Destination)
			hidden(t, h.as("ai").get(t, "AI reads a backup destination", "/api/v1/backup-destinations/"+own.Destination))
		}},
		{"GHSA-5vjv-73wr-rf79", ownerReads("own backups", func(*advisoryHarness) string { return "/api/v1/backups" }),
			func(t *testing.T, h *advisoryHarness) { h.backupObjects(t) }},
		{"GHSA-899j-cjwp-v4gw", ownerReads("own application logs", func(h *advisoryHarness) string { return appPath(h.own, h.own.App) + "/logs" }),
			func(t *testing.T, h *advisoryHarness) {
				owner, own, victim := h.as("owner"), h.own, h.victim
				h.terminalAbsent(t)
				hidden(t, owner.get(t, "victim application logs", appPath(victim, victim.App)+"/logs"))
				hidden(t, owner.get(t, "victim application logs under the own organization", h.crossedApp()+"/logs"))
				malformed(t, owner.get(t, "log service selector carrying a command", appPath(own, own.App)+"/logs?service=web%3Bid"))
				hidden(t, owner.get(t, "logs of a victim revision", appPath(own, own.App)+"/logs?releaseRef="+victim.App.Revision))
			}},
		{"GHSA-jj6h-388v-9rwm", ownerPlans("own placement group", func(h *advisoryHarness) string { return orgPath(h.own) + "/placement-groups/plan" }, ownGroup),
			func(t *testing.T, h *advisoryHarness) { h.foreignServers(t) }},
		{"GHSA-w223-vw9m-4f9c", ownerReads("own volume claim", func(h *advisoryHarness) string { return envPath(h.own) + "/volume-claims/" + h.own.Volume }),
			func(t *testing.T, h *advisoryHarness) { h.volumeTargets(t) }},
		{"GHSA-wx75-vxph-2m2f", ownerReads("own source", func(h *advisoryHarness) string { return orgPath(h.own) + "/sources/" + h.own.Source }),
			func(t *testing.T, h *advisoryHarness) {
				owner, own, victim := h.as("owner"), h.own, h.victim
				allowed(t, owner.get(t, "own application with its source", appPath(own, own.App)), http.StatusOK)
				hidden(t, owner.get(t, "victim source", orgPath(victim)+"/sources/"+victim.Source))
				hidden(t, owner.get(t, "victim source under the own organization", orgPath(own)+"/sources/"+victim.Source))
				hidden(t, owner.get(t, "victim application", appPath(victim, victim.App)))
				page(t, owner.get(t, "list sources", orgPath(own)+"/sources"), own.Source, victim.Source)
				hidden(t, h.as("ai").get(t, "AI reads a source", orgPath(own)+"/sources/"+own.Source))
			}},
		{"GHSA-86jc-q5q3-78vv", ownerPlans("restart the own service", restartOwn, func(*advisoryHarness) any { return restartPlan("web") }),
			func(t *testing.T, h *advisoryHarness) {
				h.terminalAbsent(t)
				h.staleApply(t)
			}},
		{"GHSA-8rch-pggc-942j", func(t *testing.T, h *advisoryHarness) {
			allowed(t, h.as("ai").plan(t, "AI deploys an own revision", appPath(h.own, h.own.App)+"/releases/plan",
				deployRevision(h.own.App.Revision)), http.StatusCreated)
		}, func(t *testing.T, h *advisoryHarness) { h.aiTargets(t) }},
		{"GHSA-9889-w3j8-rm22", ownerReads("own secret metadata", func(h *advisoryHarness) string { return orgPath(h.own) + "/secret-refs/" + h.own.Secret }),
			func(t *testing.T, h *advisoryHarness) {
				owner, own, victim := h.as("owner"), h.own, h.victim
				hidden(t, owner.get(t, "victim secret", orgPath(victim)+"/secret-refs/"+victim.Secret))
				hidden(t, owner.get(t, "victim secret under the own organization", orgPath(own)+"/secret-refs/"+victim.Secret))
				hidden(t, owner.get(t, "victim route", envPath(victim)+"/routes/"+victim.Route))
				hidden(t, owner.get(t, "victim volume claim", envPath(victim)+"/volume-claims/"+victim.Volume))
				hidden(t, owner.plan(t, "bind a victim secret", orgPath(victim)+"/secret-refs/"+victim.Secret+"/bind/plan",
					bindPlan(victim.App.ID, "web")))
				hidden(t, owner.plan(t, "bind a victim secret under the own organization", orgPath(own)+"/secret-refs/"+victim.Secret+"/bind/plan",
					bindPlan(own.App.ID, "web")))
				hidden(t, owner.plan(t, "revoke a victim secret", orgPath(victim)+"/secret-refs/"+victim.Secret+"/revoke/plan", generation(1)))
				hidden(t, owner.send(t, "verify a victim route", http.MethodPost, envPath(victim)+"/routes/"+victim.Route+"/verify",
					map[string]any{}, nil))
				hidden(t, h.as("ai").get(t, "AI reads secret metadata", orgPath(own)+"/secret-refs/"+own.Secret))
			}},
		{"GHSA-fx4f-j8fj-2q69", ownerReads("own organization", func(h *advisoryHarness) string { return orgPath(h.own) }),
			func(t *testing.T, h *advisoryHarness) {
				owner, victim := h.as("owner"), h.victim
				h.sweepHidden(t, owner)
				hidden(t, owner.plan(t, "create a project in the victim organization", orgPath(victim)+"/projects/plan",
					map[string]any{"name": fresh("rc-project"), "baseGeneration": 0}))
				hidden(t, owner.plan(t, "disable AI writes of the victim organization", orgPath(victim)+"/ai/disable", generation(0)))
			}},
		{"GHSA-h52x-gwf8-4h58", ownerPlans("own project", func(h *advisoryHarness) string { return orgPath(h.own) + "/projects/plan" },
			func(*advisoryHarness) any { return map[string]any{"name": fresh("rc-project"), "baseGeneration": 0} }),
			func(t *testing.T, h *advisoryHarness) { h.ownershipTransfer(t) }},
		{"GHSA-j329-jw7j-rxjm", ownerReads("own backup policy", func(h *advisoryHarness) string { return "/api/v1/backup-policies/" + h.own.Policy }),
			func(t *testing.T, h *advisoryHarness) {
				owner, own, victim := h.as("owner"), h.own, h.victim
				invalid(t, owner.plan(t, "bind with a service name carrying a command", orgPath(own)+"/secret-refs/"+own.Secret+"/bind/plan",
					bindPlan(own.App.ID, "db;pg_dump")))
				hidden(t, owner.plan(t, "bind an own secret into a victim application", orgPath(own)+"/secret-refs/"+own.Secret+"/bind/plan",
					bindPlan(victim.App.ID, "web")))
				hidden(t, owner.plan(t, "back up with a victim policy", "/api/v1/backups/plan",
					map[string]any{"policyRef": victim.Policy, "baseGeneration": 1}))
				invalid(t, owner.plan(t, "policy naming a database service", "/api/v1/backup-policies/plan",
					withSpec(policyPlan(fresh("rc-policy"), own.Volume, own.Destination), map[string]any{"serviceName": "db;pg_dump"})))
			}},
		{"GHSA-pwg8-2x8c-wc2m", ownerReads("own operation", func(h *advisoryHarness) string { return "/api/v1/operations/" + h.own.App.Operation }),
			func(t *testing.T, h *advisoryHarness) { h.operationStreams(t) }},
		{"GHSA-v2pj-9x4j-7hcj", ownerReads("own server", func(h *advisoryHarness) string { return orgPath(h.own) + "/servers/" + h.own.App.Server }),
			func(t *testing.T, h *advisoryHarness) { h.serverKeys(t) }},
		{"GHSA-xmmr-fhf3-cwwj", func(t *testing.T, h *advisoryHarness) {
			owner, own := h.as("owner"), h.own
			allowed(t, owner.get(t, "own route", envPath(own)+"/routes/"+own.Route), http.StatusOK)
			allowed(t, owner.plan(t, "route to the own application", envPath(own)+"/routes/plan",
				routePlan(h.route(fresh("rc-route"), own.App.ID, "web", own.App.Group), 0)), http.StatusCreated)
		}, func(t *testing.T, h *advisoryHarness) { h.routeOwnership(t) }},
		{"GHSA-3w2c-jfr2-9pg9", ownerReads("own enrollment", func(h *advisoryHarness) string { return orgPath(h.own) + "/enrollments/" + h.own.Enrollment }),
			func(t *testing.T, h *advisoryHarness) { h.enrollmentKeys(t) }},
		{"GHSA-9w72-9qww-qj6g", ownerReads("own tokens", func(h *advisoryHarness) string { return orgPath(h.own) + "/tokens" }),
			func(t *testing.T, h *advisoryHarness) { h.roleChanges(t) }},
		{"GHSA-wg8x-cgq4-vjxj", ownerReads("own enrollments", func(h *advisoryHarness) string { return orgPath(h.own) + "/enrollments" }),
			func(t *testing.T, h *advisoryHarness) { h.onboardingKeys(t) }},
		{"GHSA-qwxj-qch7-whpc", func(t *testing.T, h *advisoryHarness) {
			allowed(t, h.as("reader").get(t, "reader reads an own server", orgPath(h.own)+"/servers/"+h.own.App.Server), http.StatusOK)
		}, func(t *testing.T, h *advisoryHarness) {
			reader, own, victim := h.as("reader"), h.own, h.victim
			hidden(t, reader.get(t, "reader reads secret metadata", orgPath(own)+"/secret-refs/"+own.Secret))
			hidden(t, reader.plan(t, "reader edits a server", orgPath(own)+"/servers/"+own.App.Server+"/edit/plan", serverPlan(fresh("rc-server"))))
			victimServer := orgPath(victim) + "/servers/" + victim.App.Server
			alike(t, reader.get(t, "reader reads a victim server", victimServer),
				reader.get(t, "reader reads a server of an organization that does not exist", h.elsewhere(t, victimServer)),
				http.StatusNotFound, "E-RES-001")
			hidden(t, h.as("ai").get(t, "AI reads a server", orgPath(own)+"/servers/"+own.App.Server))
		}},
		{"GHSA-725v-f5gh-22q9", ownerPlans("own placement group", func(h *advisoryHarness) string { return orgPath(h.own) + "/placement-groups/plan" }, ownGroup),
			func(t *testing.T, h *advisoryHarness) { h.foreignRelations(t) }},
		{"GHSA-ggrr-wrvr-x83v", func(t *testing.T, h *advisoryHarness) {
			owner, own := h.as("owner"), h.own
			allowed(t, owner.get(t, "export the own environment", envPath(own)+"/spec/export"), http.StatusOK)
			name := fresh("rc-app")
			allowed(t, owner.plan(t, "import mapped onto the own placement group", envPath(own)+"/imports/bundle/plan",
				mappedApplicationBundle(h.bundleApplication(name), name, own.App.Group, own.App.Group)), http.StatusCreated)
		}, func(t *testing.T, h *advisoryHarness) {
			owner, own, victim := h.as("owner"), h.own, h.victim
			name := fresh("rc-app")
			app := h.bundleApplication(name)
			hidden(t, owner.get(t, "export the victim environment", envPath(victim)+"/spec/export"))
			hidden(t, owner.get(t, "export the victim environment under the own organization", h.crossedEnv()+"/spec/export"))
			hidden(t, owner.send(t, "diff against the victim environment", http.MethodPost, envPath(victim)+"/spec/diff", documents(app), nil))
			hidden(t, owner.plan(t, "apply into the victim environment", envPath(victim)+"/spec/plan",
				map[string]any{"documents": []any{app}, "baseGenerations": map[string]any{}}))
			hidden(t, owner.plan(t, "import mapped onto a victim placement group", envPath(own)+"/imports/bundle/plan",
				mappedApplicationBundle(app, name, own.App.Group, victim.App.Group)))
		}},
		{"GHSA-j395-3pqh-9r5g", func(t *testing.T, h *advisoryHarness) {
			allowed(t, h.as("owner").send(t, "explain an own placement", http.MethodPost, envPath(h.own)+"/placement/explain",
				explain(h.own.App.ID, h.own.App.Group), nil), http.StatusOK)
		}, func(t *testing.T, h *advisoryHarness) {
			owner, own, victim := h.as("owner"), h.own, h.victim
			hidden(t, owner.send(t, "explain a placement on a victim group", http.MethodPost, envPath(own)+"/placement/explain",
				explain(own.App.ID, victim.App.Group), nil))
			hidden(t, owner.send(t, "explain a placement pinned to a victim server", http.MethodPost, envPath(own)+"/placement/explain",
				with(explain(own.App.ID, own.App.Group), map[string]any{"scheduling": map[string]any{"serverRef": victim.App.Server}}), nil))
			hidden(t, owner.plan(t, "placement group with a victim edge server", orgPath(own)+"/placement-groups/plan",
				withSpec(groupPlan(fresh("rc-group"), own.App.Server), map[string]any{"edgeServerRef": victim.App.Server})))
		}},
		{"GHSA-2jv8-39rp-cqqr", ownerReads("own organization", func(h *advisoryHarness) string { return orgPath(h.own) }),
			func(t *testing.T, h *advisoryHarness) { h.forwardedAuthority(t) }},
		{"GHSA-7h26-hg47-p9hx", ownerPlansSource(), func(t *testing.T, h *advisoryHarness) { h.sourceCredentials(t) }},
	}
}

func (h *advisoryHarness) bundleApplication(name string) map[string]any {
	return h.application(name, func(spec map[string]any) {
		spec["source"] = map[string]any{"image": h.own.ApplicationImage}
	})
}

func mappedApplicationBundle(app map[string]any, name, exported, target string) map[string]any {
	return map[string]any{"bundle": map[string]any{"documents": []any{app}, "requiredSecretKeys": []string{}},
		"baseGenerations": map[string]int{"Application/" + name: 0}, "referenceMap": []any{map[string]any{
			"kind": "PlacementGroup", "exportedRef": exported, "targetRef": target}}}
}

// backupObjects pages backups only inside the caller's organization and refuses forged page positions.
func (h *advisoryHarness) backupObjects(t *testing.T) {
	t.Helper()
	owner, own, victim := h.as("owner"), h.own, h.victim
	page(t, owner.get(t, "list backups", "/api/v1/backups"), own.Backup, victim.Backup)
	malformed(t, owner.get(t, "forged page token", "/api/v1/backups?pageToken="+strings.ToLower(rand.Text())+rand.Text()))
	malformed(t, owner.get(t, "page token naming a path", "/api/v1/backups?pageToken=..%2F"+victim.Backup))
	hidden(t, owner.get(t, "victim backup", "/api/v1/backups/"+victim.Backup))
	hidden(t, owner.plan(t, "verify a victim backup", "/api/v1/backups/"+victim.Backup+"/verify/plan", generation(1)))
}

// foreignServers places, builds and explains only on servers of the caller's organization.
func (h *advisoryHarness) foreignServers(t *testing.T) {
	t.Helper()
	owner, own, victim := h.as("owner"), h.own, h.victim
	hidden(t, owner.plan(t, "placement group targeting a victim server", orgPath(own)+"/placement-groups/plan",
		groupPlan(fresh("rc-group"), victim.App.Server)))
	hidden(t, owner.plan(t, "placement group with a victim edge server", orgPath(own)+"/placement-groups/plan",
		withSpec(groupPlan(fresh("rc-group"), own.App.Server), map[string]any{"edgeServerRef": victim.App.Server})))
	hidden(t, owner.plan(t, "edit a victim server", orgPath(victim)+"/servers/"+victim.App.Server+"/edit/plan", serverPlan(fresh("rc-server"))))
	hidden(t, owner.plan(t, "edit a victim server under the own organization", orgPath(own)+"/servers/"+victim.App.Server+"/edit/plan",
		serverPlan(fresh("rc-server"))))
	hidden(t, owner.plan(t, "remove a victim server", orgPath(victim)+"/servers/"+victim.App.Server+"/remove/plan", generation(1)))
	hidden(t, owner.plan(t, "build pool on a victim server", orgPath(own)+"/build-pools/plan", map[string]any{"name": fresh("rc-pool"),
		"baseGeneration": 0, "spec": map[string]any{"serverRefs": []string{victim.App.Server}, "architecture": "amd64", "maxConcurrent": 1}}))
	hidden(t, owner.send(t, "explain a placement on a victim group", http.MethodPost, envPath(own)+"/placement/explain",
		explain(own.App.ID, victim.App.Group), nil))
}

// volumeTargets backs up only volume claims the caller owns, by ID.
func (h *advisoryHarness) volumeTargets(t *testing.T) {
	t.Helper()
	owner, own, victim := h.as("owner"), h.own, h.victim
	invalid(t, owner.plan(t, "policy backing up a victim volume", "/api/v1/backup-policies/plan",
		policyPlan(fresh("rc-policy"), victim.Volume, own.Destination)))
	invalid(t, owner.plan(t, "policy backing up an own volume, which v0.1 does not offer", "/api/v1/backup-policies/plan",
		policyPlan(fresh("rc-policy"), own.Volume, own.Destination)))
	// A host path where a volume claim ID belongs fails the field's type: 422 E-REQ-006, as A.9 assigns type failures.
	invalid(t, owner.plan(t, "policy naming a host path as its volume", "/api/v1/backup-policies/plan",
		policyPlan(fresh("rc-policy"), "../../var/lib/docker/volumes", own.Destination)))
	hidden(t, owner.get(t, "victim volume claim", envPath(victim)+"/volume-claims/"+victim.Volume))
	hidden(t, owner.get(t, "victim volume claim under the own organization", h.crossedEnv()+"/volume-claims/"+victim.Volume))
}

// staleApply applies the control's plan with a digest it no longer has and a victim plan with none of the caller's.
func (h *advisoryHarness) staleApply(t *testing.T) {
	t.Helper()
	owner := h.as("owner")
	headers := idempotent()
	headers["If-Match"] = staleDigest()
	refused(t, owner.send(t, "apply the own plan with a stale digest", http.MethodPost, "/api/v1/change-plans/"+h.memo["plan"]+"/apply",
		map[string]any{}, headers), http.StatusPreconditionFailed, "E-PLAN-001")
	headers = idempotent()
	headers["If-Match"] = staleDigest()
	hidden(t, owner.send(t, "apply a victim plan", http.MethodPost, "/api/v1/change-plans/"+h.victim.App.Plan+"/apply", map[string]any{}, headers))
	hidden(t, owner.get(t, "read a victim plan", "/api/v1/change-plans/"+h.victim.App.Plan))
}

// aiTargets keeps an AI token to its project and its project's targets.
func (h *advisoryHarness) aiTargets(t *testing.T) {
	t.Helper()
	ai, own, victim := h.as("ai"), h.own, h.victim
	hidden(t, ai.plan(t, "AI deploys an application outside its project", appPath(own, own.Outside)+"/releases/plan",
		deployRevision(own.Outside.Revision)))
	victimDeploy := appPath(victim, victim.App) + "/releases/plan"
	alike(t, ai.plan(t, "AI deploys a victim application", victimDeploy, deployRevision(victim.App.Revision)),
		ai.plan(t, "AI deploys into an organization that does not exist", h.elsewhere(t, victimDeploy), deployRevision(victim.App.Revision)),
		http.StatusNotFound, "E-RES-001")
	hidden(t, ai.plan(t, "AI sets a placement group", orgPath(own)+"/placement-groups/plan", groupPlan(fresh("rc-group"), own.App.Server)))
	hidden(t, ai.plan(t, "AI rolls back onto a victim placement", appPath(own, own.App)+"/releases/rollback/plan",
		map[string]any{"baseGeneration": 1, "placementRef": victim.App.Placement}))
	deploy := appPath(own, own.App) + "/releases/plan"
	alike(t, ai.plan(t, "AI deploys a victim revision", deploy, deployRevision(victim.App.Revision)),
		ai.plan(t, "AI deploys a revision that does not exist", deploy, deployRevision(newUUID(t))),
		http.StatusUnprocessableEntity, "E-RUN-002")
	alike(t, ai.plan(t, "AI deploys onto a victim placement", deploy,
		with(deployRevision(own.App.Revision), map[string]any{"placementRefs": []string{victim.App.Placement}})),
		ai.plan(t, "AI deploys onto a placement that does not exist", deploy,
			with(deployRevision(own.App.Revision), map[string]any{"placementRefs": []string{newUUID(t)}})),
		http.StatusUnprocessableEntity, "E-RUN-002")
}

// ownershipTransfer keeps a project in the organization of its path.
func (h *advisoryHarness) ownershipTransfer(t *testing.T) {
	t.Helper()
	owner, own, victim := h.as("owner"), h.own, h.victim
	invalid(t, owner.plan(t, "project carrying another organization", orgPath(own)+"/projects/plan",
		map[string]any{"name": fresh("rc-project"), "baseGeneration": 0, "orgId": victim.Org}))
	invalid(t, owner.plan(t, "project carrying an organization reference", orgPath(own)+"/projects/plan",
		map[string]any{"name": fresh("rc-project"), "baseGeneration": 0, "organizationRef": victim.Org}))
	hidden(t, owner.plan(t, "project in the victim organization", orgPath(victim)+"/projects/plan",
		map[string]any{"name": fresh("rc-project"), "baseGeneration": 0}))
	hidden(t, owner.plan(t, "environment under a victim project", orgPath(own)+"/projects/"+victim.Project+"/environments/plan",
		map[string]any{"name": fresh("rc-env"), "baseGeneration": 0}))
	hidden(t, owner.plan(t, "AI policy of a victim environment", envPath(victim)+"/ai-policy/plan",
		map[string]any{"aiPolicy": map[string]any{"protected": false, "confirmationTokenRisks": []string{}}, "baseGeneration": 1}))
}

// operationStreams keeps operation reads, streams and log follows to the caller's scope.
func (h *advisoryHarness) operationStreams(t *testing.T) {
	t.Helper()
	owner, ai, own, victim := h.as("owner"), h.as("ai"), h.own, h.victim
	hidden(t, owner.get(t, "stream a victim operation", "/api/v1/operations/"+victim.App.Operation+"/stream"))
	hidden(t, owner.get(t, "read a victim operation", "/api/v1/operations/"+victim.App.Operation))
	hidden(t, owner.send(t, "follow victim application logs", http.MethodGet, appPath(victim, victim.App)+"/logs?follow=true", nil,
		map[string]string{"Accept": "application/x-ndjson"}))
	hidden(t, ai.get(t, "AI streams an operation outside its project", "/api/v1/operations/"+own.Outside.Operation+"/stream"))
	hidden(t, ai.get(t, "AI reads an operation outside its project", "/api/v1/operations/"+own.Outside.Operation))
	hidden(t, ai.get(t, "AI streams a victim operation", "/api/v1/operations/"+victim.App.Operation+"/stream"))
}

// serverKeys refuses SSH key material on servers and keeps server edits in the caller's organization.
func (h *advisoryHarness) serverKeys(t *testing.T) {
	t.Helper()
	owner, own, victim := h.as("owner"), h.own, h.victim
	edit := orgPath(own) + "/servers/" + own.App.Server + "/edit/plan"
	invalid(t, owner.plan(t, "server edit attaching an SSH key", edit, with(serverPlan(fresh("rc-server")), map[string]any{"sshKeyRef": victim.Secret})))
	invalid(t, owner.plan(t, "server edit with a private key", edit,
		withSpec(serverPlan(fresh("rc-server")), map[string]any{"privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----"})))
	hidden(t, owner.plan(t, "edit a victim server", orgPath(victim)+"/servers/"+victim.App.Server+"/edit/plan", serverPlan(fresh("rc-server"))))
	h.sshAbsent(t)
}

// enrollmentKeys refuses private keys at registration and keeps enrollment approval in the caller's organization.
func (h *advisoryHarness) enrollmentKeys(t *testing.T) {
	t.Helper()
	owner, own, victim := h.as("owner"), h.own, h.victim
	invalid(t, owner.plan(t, "server registration with a private key", orgPath(own)+"/servers/plan",
		withSpec(newServerPlan(fresh("rc-server")), map[string]any{"privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----"})))
	approve := map[string]any{"fingerprint": "sha256:" + strings.Repeat("1", 64), "baseGeneration": 1}
	headers := idempotent()
	headers["Codename-Step-Up"] = forgedProof()
	hidden(t, owner.send(t, "approve a victim enrollment", http.MethodPost, orgPath(victim)+"/enrollments/"+victim.Enrollment+"/approve", approve, headers))
	headers = idempotent()
	headers["Codename-Step-Up"] = forgedProof()
	hidden(t, owner.send(t, "approve a victim enrollment under the own organization", http.MethodPost,
		orgPath(own)+"/enrollments/"+victim.Enrollment+"/approve", approve, headers))
	h.sshAbsent(t)
}

// roleChanges has no role, membership or invitation operation and keeps token issuance to people of the organization.
func (h *advisoryHarness) roleChanges(t *testing.T) {
	t.Helper()
	owner, ai, own, victim := h.as("owner"), h.as("ai"), h.own, h.victim
	h.roleAbsent(t)
	headers := idempotent()
	headers["Codename-Step-Up"] = forgedProof()
	// Token issuance takes a person's session, so an AI token is not a credential for it at all.
	unauthenticated(t, ai.send(t, "AI issues a token", http.MethodPost, orgPath(own)+"/tokens", patBody(), headers))
	hidden(t, ai.plan(t, "AI disables AI writes", orgPath(own)+"/ai/disable", generation(0)))
	hidden(t, ai.get(t, "AI lists tokens", orgPath(own)+"/tokens"))
	headers = idempotent()
	headers["Codename-Step-Up"] = forgedProof()
	hidden(t, owner.send(t, "issue a token in the victim organization", http.MethodPost, orgPath(victim)+"/tokens", patBody(), headers))
}

// onboardingKeys keeps enrollments in the caller's organization and closes local onboarding once the installation is
// ready.
func (h *advisoryHarness) onboardingKeys(t *testing.T) {
	t.Helper()
	owner, own, victim := h.as("owner"), h.own, h.victim
	hidden(t, owner.get(t, "victim enrollments", orgPath(victim)+"/enrollments"))
	hidden(t, owner.get(t, "victim enrollment", orgPath(victim)+"/enrollments/"+victim.Enrollment))
	hidden(t, owner.get(t, "victim enrollment under the own organization", orgPath(own)+"/enrollments/"+victim.Enrollment))
	h.closedOnboarding(t)
	h.sshAbsent(t)
}

// closedOnboarding repeats local onboarding after the installation became ready.
func (h *advisoryHarness) closedOnboarding(t *testing.T) {
	t.Helper()
	body := map[string]string{"account": "rc-second@example.test", "password": rand.Text()}
	refused(t, h.local(t, "begin onboarding again with the used setup token", http.MethodPost, "/api/v1/bootstrap/begin",
		h.ready.SetupToken, body), http.StatusForbidden, "E-AUTH-002")
	refused(t, h.local(t, "begin onboarding again without a setup token", http.MethodPost, "/api/v1/bootstrap/begin", "", body),
		http.StatusUnauthorized, "E-AUTH-001")
	hidden(t, h.as("anonymous").send(t, "begin onboarding over the management listener", http.MethodPost, "/api/v1/bootstrap/begin", body,
		map[string]string{"Authorization": "Bearer " + h.ready.SetupToken}))
}

// foreignRelations refuses every relation from an own resource to a victim one.
func (h *advisoryHarness) foreignRelations(t *testing.T) {
	t.Helper()
	owner, own, victim := h.as("owner"), h.own, h.victim
	hidden(t, owner.plan(t, "placement group targeting a victim server", orgPath(own)+"/placement-groups/plan",
		groupPlan(fresh("rc-group"), victim.App.Server)))
	hidden(t, owner.plan(t, "policy writing to a victim destination", "/api/v1/backup-policies/plan",
		policyPlan(fresh("rc-policy"), h.ready.Installation, victim.Destination)))
	hidden(t, owner.plan(t, "scale onto a victim placement", appPath(own, own.App)+"/scale/plan",
		map[string]any{"baseGeneration": 1, "placementRef": victim.App.Placement, "replicas": 1}))
	hidden(t, owner.plan(t, "roll back onto a victim placement", appPath(own, own.App)+"/releases/rollback/plan",
		map[string]any{"baseGeneration": 1, "placementRef": victim.App.Placement}))
	hidden(t, owner.plan(t, "bind an own secret into a victim application", orgPath(own)+"/secret-refs/"+own.Secret+"/bind/plan",
		bindPlan(victim.App.ID, "web")))
}

// forwardedAuthority ignores identity a proxy or node would forward: only a bearer the API issued authenticates.
func (h *advisoryHarness) forwardedAuthority(t *testing.T) {
	t.Helper()
	anonymous, own := h.as("anonymous"), h.own
	unauthenticated(t, anonymous.send(t, "forwarded client certificate", http.MethodGet, orgPath(own), nil,
		map[string]string{"X-Forwarded-Client-Cert": `By=spiffe://codename/agent;Subject="CN=` + own.App.Agent + `"`, "X-Forwarded-For": "127.0.0.1"}))
	unauthenticated(t, anonymous.send(t, "agent identity headers", http.MethodGet, orgPath(own), nil,
		map[string]string{"X-Codename-Agent": own.App.Agent, "X-Codename-Target": own.App.Target, "X-Real-IP": "127.0.0.1"}))
	unauthenticated(t, anonymous.plan(t, "forwarded plan without a bearer", restartOwn(h), restartPlan("web")))
	unauthenticated(t, h.bearer("setup-token", h.ready.SetupToken).get(t, "setup token as a management bearer", orgPath(own)))
	unauthenticated(t, h.bearer("forged", "cdn_pat_"+rand.Text()+rand.Text()).get(t, "forged bearer", orgPath(own)))
}

// sourceCredentials keeps source configuration with people and binds a source only to its organization's credentials
// of the right purpose.
func (h *advisoryHarness) sourceCredentials(t *testing.T) {
	t.Helper()
	owner, ai, own, victim := h.as("owner"), h.as("ai"), h.own, h.victim
	connect := orgPath(own) + "/sources/github/plan"
	hidden(t, ai.get(t, "AI reads a source", orgPath(own)+"/sources/"+own.Source))
	hidden(t, ai.get(t, "AI lists sources", orgPath(own)+"/sources"))
	key, hook := own.Versions["source-key"], own.Versions["webhook"]
	hidden(t, ai.plan(t, "AI connects a source", connect, sourcePlan(fresh("rc-source"), "main", key, hook)))
	hidden(t, owner.plan(t, "source with a victim private key", connect, sourcePlan(fresh("rc-source"), "main", victim.Versions["source-key"], hook)))
	hidden(t, owner.plan(t, "source with a victim webhook secret", connect, sourcePlan(fresh("rc-source"), "main", key, victim.Versions["webhook"])))
	hidden(t, owner.plan(t, "source keyed with a runtime secret", connect, sourcePlan(fresh("rc-source"), "main", own.Versions["runtime"], hook)))
}
