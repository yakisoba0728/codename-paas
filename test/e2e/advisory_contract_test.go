//go:build linux && integration

package e2e

import (
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"testing"
)

func TestAdvisoryProductContracts(t *testing.T) {
	h := newAdvisoryHarness(t)
	for _, suite := range []advisorySuite{
		{"CT-POL-01", v01ControlPlane, productPolicyCases()},
		{"CT-VOL-01", v01ControlPlane, productVolumeCases()},
		{"CT-EDGE-01", v01ControlPlane, productEdgeCases()},
		{"CT-SEC-01", v01ControlPlane, productSecretCases()},
	} {
		t.Run(suite.name, func(t *testing.T) {
			for _, c := range suite.cases {
				t.Run(c.id+"/"+suite.cell, func(t *testing.T) { h.run(t, c) })
			}
		})
	}
}

// planBoundary submits the accepted and refused variants to the same product route.
func planBoundary(id string, path func(*advisoryHarness) string, body func(*advisoryHarness) map[string]any, modify func(map[string]any)) advisoryCase {
	return advisoryCase{id,
		ownerPlans("plan with supported input", path, func(h *advisoryHarness) any { return body(h) }),
		func(t *testing.T, h *advisoryHarness) {
			input := body(h)
			modify(input)
			invalid(t, h.as("owner").plan(t, "refuse input outside the plan contract", path(h), input))
		}}
}

func specBoundary(id string, change func(map[string]any)) advisoryCase {
	return advisoryCase{id, ownerValidatesApplication, func(t *testing.T, h *advisoryHarness) {
		doc := h.application(fresh("rc-app"), change)
		reply := h.as("owner").send(t, "validate a declaration outside the contract", http.MethodPost,
			envPath(h.own)+"/spec/validate", documents(doc), nil)
		invalid(t, reply)
	}}
}

func webService(spec map[string]any) map[string]any {
	return spec["services"].(map[string]any)["web"].(map[string]any)
}

func serviceField(field string, value any) func(map[string]any) {
	return func(spec map[string]any) { webService(spec)[field] = value }
}

func productPolicyCases() []advisoryCase {
	ownAppRead := ownerReads("own application", func(h *advisoryHarness) string { return appPath(h.own, h.own.App) })
	backupRead := ownerReads("own backup", func(h *advisoryHarness) string { return "/api/v1/backups/" + h.own.Backup })
	sourcePath := func(h *advisoryHarness) string { return orgPath(h.own) + "/sources/github/plan" }
	sourceBody := func(h *advisoryHarness) map[string]any { return ownSource(h, "main") }
	serverAdd := func(h *advisoryHarness) string { return orgPath(h.own) + "/servers/plan" }
	serverBody := func(*advisoryHarness) map[string]any { return newServerPlan(fresh("rc-server")) }
	deployPath := func(h *advisoryHarness) string { return appPath(h.own, h.own.App) + "/releases/plan" }
	deployBody := func(h *advisoryHarness) map[string]any { return deployRevision(h.own.App.Revision) }

	terminalAbsent := func(t *testing.T, h *advisoryHarness) { h.terminalAbsent(t) }
	cases := []advisoryCase{
		{"GHSA-vx6x-6559-x35r", ownAppRead, terminalAbsent},
		{"GHSA-mw6q-2hmg-mhxv", ownAppRead, terminalAbsent},
		{"GHSA-r89g-h7x9-phr2", ownAppRead, func(t *testing.T, h *advisoryHarness) { h.scheduleAbsent(t) }},
		{"GHSA-f7mp-9jfp-mjrr", backupRead, func(t *testing.T, h *advisoryHarness) { h.restoreAbsent(t) }},
		{"GHSA-q33h-22xm-4cgh", backupRead, func(t *testing.T, h *advisoryHarness) { h.restoreAbsent(t) }},
		{"GHSA-wcp5-g62q-jfr9", ownAppRead, func(t *testing.T, h *advisoryHarness) { h.fileAbsent(t) }},
		{"GHSA-5vjv-73wr-rf79", backupRead, func(t *testing.T, h *advisoryHarness) {
			path := "/api/v1/backup-destinations/" + h.own.Destination + "/objects"
			h.absent(t, "direct backup object browsing", []string{"objects"}, [2]string{http.MethodGet, path})
		}},
		{"GHSA-9f4v-6m79-92m8", ownAppRead, func(t *testing.T, h *advisoryHarness) { h.terminalAbsent(t) }},
		{"GHSA-9x85-7gxq-fcr3", ownerPlansSource(), func(t *testing.T, h *advisoryHarness) {
			path := appPath(h.own, h.own.App) + "/git-receive"
			spec, err := server.GetSpec()
			require(t, err)
			words := []string{"receive"}
			paths := catalogLacksExcept(t, spec, "direct Git receive", words, func(_, _ string, op *openapi3.Operation) bool {
				return op.OperationID == "ReceiveGitHubWebhook"
			})
			h.recordAndProbeAbsence(t, paths, "direct Git receive", words, [2]string{http.MethodPost, path})
		}},
		{"GHSA-wmqj-wr9q-327p", ownerReads("scoped application logs", func(h *advisoryHarness) string {
			return appPath(h.own, h.own.App) + "/logs"
		}), func(t *testing.T, h *advisoryHarness) {
			path := appPath(h.own, h.own.App) + "/containers/web-1/logs"
			h.absent(t, "direct container logs", []string{"container", "containers"}, [2]string{http.MethodGet, path})
		}},
		{"GHSA-r73h-qr3p-hf7f", ownerReads("scoped releases", func(h *advisoryHarness) string {
			return appPath(h.own, h.own.Served) + "/releases"
		}), func(t *testing.T, h *advisoryHarness) {
			malformed(t, h.as("owner").get(t, "reject a non-UUID release ID", appPath(h.own, h.own.Served)+"/releases/not-a-uuid"))
		}},
		{"GHSA-2xjq-p4xx-5x2p", backupRead, func(t *testing.T, h *advisoryHarness) {
			malformed(t, h.as("owner").plan(t, "reject a filename as a backup ID", "/api/v1/backups/fixture.dump/verify/plan", generation(1)))
		}},
		specBoundary("GHSA-5cvm-v3wv-2gw3", serviceField("command", []string{"fixture-command"})),
		specBoundary("GHSA-72vm-7pc2-x95w", serviceField("schedule", "*/5 * * * *")),
		specBoundary("GHSA-j395-3pqh-9r5g", serviceField("network", "host")),
		specBoundary("GHSA-gjqq-6r35-w3r8", serviceField("labels", map[string]any{"lifecycle.pre-update": "true"})),
		specBoundary("GHSA-5cg9-38qj-8mc3", gitSource("ssh://git@github.com/example/rc.git", "main")),
	}
	cases = append(cases, planBoundary("GHSA-3frc-cfh9-ch2c", sourcePath, sourceBody,
		func(body map[string]any) { body["approvedBranch"] = "main not-a-ref" }))
	cases = append(cases, planBoundary("GHSA-grrj-6xrh-j6vp", sourcePath, sourceBody,
		func(body map[string]any) { body["repositoryId"] = "workspace/web" }))
	for _, c := range []struct{ id, field, value string }{
		{"GHSA-x2p2-qq8g-2mqq", "apiBaseUrl", "https://git.example.test"},
		{"GHSA-qx24-jhwj-8w6x", "accessToken", "synthetic-canary"},
		{"GHSA-6693-xv3f-69px", "sshHost", "git.example.test:22"},
	} {
		cases = append(cases, planBoundary(c.id, sourcePath, sourceBody,
			func(body map[string]any) { body[c.field] = c.value }))
	}
	cases = append(cases, planBoundary("GHSA-cg8g-x23v-5fw8", deployPath, deployBody,
		func(body map[string]any) {
			body["git"] = map[string]any{"sourceSha": "main"}
			delete(body, "revisionRef")
		}))
	cases = append(cases, planBoundary("GHSA-qxcw-cx35-2hrw", deployPath, deployBody,
		func(body map[string]any) {
			body["git"] = map[string]any{"sourceSha": strings.Repeat("a", 40), "url": "https://git.example.test/team/web.git"}
			delete(body, "revisionRef")
		}))
	cases = append(cases, planBoundary("GHSA-jj6h-388v-9rwm", deployPath, deployBody,
		func(body map[string]any) { body["placementRefs"] = []string{"swarm-manager-1"} }))
	cases = append(cases, planBoundary("GHSA-fcgq-jjfg-hrhj", restartOwn,
		func(*advisoryHarness) map[string]any { return restartPlan("web") },
		func(body map[string]any) { body["service"] = "web not-a-service" }))
	cases = append(cases, planBoundary("GHSA-9wqm-fg79-4748", serverAdd, serverBody,
		func(body map[string]any) {
			body["spec"].(map[string]any)["ssh"] = map[string]any{"host": "server.example.test"}
		}))
	cases = append(cases, planBoundary("GHSA-3w2c-jfr2-9pg9", serverAdd, serverBody,
		func(body map[string]any) { body["spec"].(map[string]any)["sshPrivateKey"] = "synthetic-canary" }))
	cases = append(cases, planBoundary("GHSA-v2pj-9x4j-7hcj",
		func(h *advisoryHarness) string { return orgPath(h.own) + "/servers/" + h.own.App.Server + "/edit/plan" },
		func(*advisoryHarness) map[string]any { return serverPlan("rc-node") },
		func(body map[string]any) { body["sshKeyRef"] = "synthetic-canary" }))
	cases = append(cases, planBoundary("GHSA-w6r4-f26v-8g36", func(h *advisoryHarness) string { return orgPath(h.own) + "/registries/plan" },
		func(h *advisoryHarness) map[string]any {
			return registryBody("https://registry.example.test", h.own.Versions["registry-pull"])
		},
		func(body map[string]any) { body["origin"] = "http://registry.example.test" }))
	cases = append(cases, planBoundary("GHSA-2gq3-9q77-8hgv", func(*advisoryHarness) string { return "/api/v1/backup-destinations/plan" },
		func(h *advisoryHarness) map[string]any { return destinationBody(h, "rc/new") },
		func(body map[string]any) { body["rcloneFlags"] = []string{"fixture-argument"} }))
	route := func(h *advisoryHarness) map[string]any {
		return routePlan(h.route(fresh("rc-route"), h.own.App.ID, "web", h.own.App.Group), 0)
	}
	return append(cases, planBoundary("GHSA-xmmr-fhf3-cwwj", func(h *advisoryHarness) string { return envPath(h.own) + "/routes/plan" },
		route, func(body map[string]any) { body["spec"].(map[string]any)["service"] = "web.default.svc" }))
}

func productVolumeCases() []advisoryCase {
	var cases []advisoryCase
	for _, c := range []struct{ id, field, value string }{
		{"GHSA-2xjq-p4xx-5x2p", "hostPath", "/srv/restore"},
		{"GHSA-wcp5-g62q-jfr9", "subPath", "/outside"},
		{"GHSA-q33h-22xm-4cgh", "source", "/srv/dumps/db.sql"},
	} {
		cases = append(cases, advisoryCase{c.id, ownerValidatesApplication, func(t *testing.T, h *advisoryHarness) {
			app := h.application(fresh("rc-app"), serviceField("volumes",
				[]any{map[string]any{"claimRef": h.own.Volume, "mountPath": "/data", c.field: c.value}}))
			invalid(t, h.as("owner").send(t, "refuse an unapproved mount source", http.MethodPost,
				envPath(h.own)+"/spec/validate", documents(app), nil))
		}})
	}
	return append(cases, advisoryCase{"GHSA-87rx-r765-9c93",
		ownerReads("own application", func(h *advisoryHarness) string { return appPath(h.own, h.own.App) }),
		func(t *testing.T, h *advisoryHarness) { h.statsAbsent(t) }})
}

func productEdgeCases() []advisoryCase {
	path := func(h *advisoryHarness) string { return envPath(h.own) + "/routes/plan" }
	body := func(h *advisoryHarness) map[string]any {
		return routePlan(h.route(fresh("rc-route"), h.own.App.ID, "web", h.own.App.Group), 0)
	}
	return []advisoryCase{{"GHSA-xmmr-fhf3-cwwj",
		ownerPlans("plan an own route to a declared port", path, func(h *advisoryHarness) any { return body(h) }),
		func(t *testing.T, h *advisoryHarness) {
			input := body(h)
			input["spec"].(map[string]any)["port"] = "undeclared-port"
			hidden(t, h.as("owner").plan(t, "refuse a port outside the declared service", path(h), input))
		}}}
}

func productSecretCases() []advisoryCase {
	source := func(h *advisoryHarness) string { return orgPath(h.own) + "/sources/" + h.own.Source }
	server := func(h *advisoryHarness) string { return orgPath(h.own) + "/servers/" + h.own.App.Server }
	secret := func(h *advisoryHarness) string { return orgPath(h.own) + "/secret-refs/" + h.own.Secret }
	registry := func(h *advisoryHarness) string { return orgPath(h.own) + "/registries/" + h.own.App.Registry }
	serverWrite := func(field string) step {
		return func(t *testing.T, h *advisoryHarness) {
			body := newServerPlan(fresh("rc-server"))
			body["spec"].(map[string]any)[field] = "synthetic-canary"
			invalid(t, h.as("owner").plan(t, "reject an inline server credential", orgPath(h.own)+"/servers/plan", body))
		}
	}
	reads := func(paths ...func(*advisoryHarness) string) step {
		return func(t *testing.T, h *advisoryHarness) {
			for _, path := range paths {
				ownerReads("metadata without credential bytes", path)(t, h)
			}
		}
	}
	return []advisoryCase{
		{"GHSA-56qv-89fq-3h2q", reads(func(h *advisoryHarness) string { return "/api/v1/backup-destinations/" + h.own.Destination },
			func(*advisoryHarness) string { return "/api/v1/backup-destinations" }), func(t *testing.T, h *advisoryHarness) {
			invalid(t, h.as("owner").plan(t, "reject inline storage credentials", "/api/v1/backup-destinations/plan",
				with(destinationBody(h, "rc/new"), map[string]any{"secretAccessKey": "synthetic-canary"})))
		}},
		{"GHSA-wx75-vxph-2m2f", reads(source, func(h *advisoryHarness) string { return orgPath(h.own) + "/sources" }),
			func(t *testing.T, h *advisoryHarness) {
				invalid(t, h.as("owner").plan(t, "reject an inline source key", orgPath(h.own)+"/sources/github/plan",
					with(ownSource(h, "main"), map[string]any{"privateKey": "synthetic-canary"})))
			}},
		{"GHSA-9889-w3j8-rm22", reads(secret,
			func(h *advisoryHarness) string { return envPath(h.own) + "/routes/" + h.own.Route },
			func(h *advisoryHarness) string { return envPath(h.own) + "/volume-claims/" + h.own.Volume }),
			func(t *testing.T, h *advisoryHarness) {
				invalid(t, h.as("owner").plan(t, "reject inline registry credentials", orgPath(h.own)+"/registries/plan",
					with(registryBody("https://registry.example.test", h.own.Versions["registry-pull"]), map[string]any{"password": "synthetic-canary"})))
			}},
		{"GHSA-w9cp-jqfw-4xj9", reads(server, func(h *advisoryHarness) string { return orgPath(h.own) + "/servers" }), serverWrite("privateKey")},
		{"GHSA-wg8x-cgq4-vjxj", reads(server), serverWrite("sshKeyId")},
		{"GHSA-qwxj-qch7-whpc", reads(server, registry), func(t *testing.T, h *advisoryHarness) {
			invalid(t, h.as("owner").plan(t, "reject credentials in a server edit", server(h)+"/edit/plan",
				withSpec(serverPlan("rc-node"), map[string]any{"credentials": "synthetic-canary"})))
		}},
		{"GHSA-ggrr-wrvr-x83v", reads(secret, func(h *advisoryHarness) string { return orgPath(h.own) + "/secret-refs" }),
			func(t *testing.T, h *advisoryHarness) {
				h.absent(t, "an environment clone with secrets", []string{"clone"}, [2]string{http.MethodPost, envPath(h.own) + "/clone/plan"})
			}},
		{"GHSA-7h26-hg47-p9hx", reads(source), func(t *testing.T, h *advisoryHarness) {
			h.absent(t, "a source file write API", []string{"files"}, [2]string{http.MethodPut, source(h) + "/files"})
		}},
	}
}
