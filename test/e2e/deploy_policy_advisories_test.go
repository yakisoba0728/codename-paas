//go:build linux && deploy && integration

package e2e

import (
	"net/http"
	"testing"
)

func deployedPolicyCases(own *deployTenant) []deployCase {
	cases := append(deployedShellCases(own), deployedFilePolicyCases(own)...)
	for _, rule := range []struct {
		id, field string
		value     any
	}{
		{"GHSA-qh6h-669j-77rw", "command", []string{"fixture-command"}},
		{"GHSA-234r-xrrg-m8f3", "interpolate", true},
		{"GHSA-h5xw-7xvp-xrxr", "privileged", true},
		{"GHSA-8g8g-9pv7-8jmg", "cap_add", []string{"SYS_ADMIN"}},
		{"GHSA-fccf-j7qf-2xp9", "pid", "host"},
		{"GHSA-gjqq-6r35-w3r8", "labels", map[string]string{"lifecycle.pre-update": "true"}},
	} {
		cases = append(cases, deployCase{rule.id, func(t *testing.T) {
			allowed(t, own.owner.get(t, "read the completed deployment", own.operation), http.StatusOK)
		}, func(t *testing.T) {
			denyDeployedField(t, own, rule.field, rule.value)
		}})
	}
	return cases
}

func deployedFilePolicyCases(own *deployTenant) []deployCase {
	control := func(t *testing.T) {
		spec := own.appSpec()
		doc := deployedAppDocument(spec)
		reply := own.owner.send(t, "validate the supported workload declaration", http.MethodPost,
			own.environment+"/spec/validate", documents(doc), nil)
		if valid, ok := validation(reply); !ok || !valid {
			t.Fatal("the deployed application declaration did not validate")
		}
	}
	var cases []deployCase
	for _, tc := range []struct {
		id, method, path string
		words            []string
	}{
		{"GHSA-9m66-74x3-5mwr", http.MethodPost, "/uploads/plan", []string{"upload", "uploads"}},
		{"GHSA-56g6-wjr4-5q7p", http.MethodGet, "/repository/files", []string{"tree", "browse", "files"}},
		{"GHSA-945r-hp2m-928m", http.MethodDelete, "/volume-files/fixture.txt", []string{"files", "file"}},
		{"GHSA-h542-rh5v-qgj2", http.MethodPost, "/files/patch", []string{"files", "patch"}},
		{"GHSA-phrr-h3mm-9vp6", http.MethodPost, "/patches/render", []string{"patches", "render"}},
	} {
		cases = append(cases, deployCase{tc.id, control, func(t *testing.T) {
			catalogLacks(t, "direct workload file operations", tc.words)
			hidden(t, own.owner.send(t, "refuse an unavailable workload file operation", tc.method, own.appPath()+tc.path, nil, nil))
		}})
	}
	for _, tc := range []struct {
		id    string
		field string
		value any
	}{
		{"GHSA-5mqv-h2xh-fvhg", "configFiles", []string{"app.conf"}},
		{"GHSA-24mp-fc9q-c884", "initScripts", []string{"fixture.sql"}},
		{"GHSA-8r5w-vqjr-8c44", "composePath", "compose.yml"},
		{"GHSA-x2r4-3gv4-jv6x", "composeDiscovery", true},
	} {
		cases = append(cases, deployCase{tc.id, control, func(t *testing.T) {
			denyDeployedField(t, own, tc.field, tc.value)
		}})
	}
	return cases
}

func deployedAppDocument(spec map[string]any) map[string]any {
	return map[string]any{"apiVersion": "codename.example/v1alpha1", "kind": "Application",
		"metadata": map[string]string{"name": "deploy-app"}, "spec": spec}
}

func denyDeployedField(t *testing.T, own *deployTenant, field string, value any) {
	t.Helper()
	spec := own.appSpec()
	webService(spec)[field] = value
	doc := deployedAppDocument(spec)
	invalid(t, own.owner.plan(t, "reject an unsupported field in a deployed workload plan", own.environment+"/spec/plan",
		map[string]any{"documents": []any{doc}, "baseGenerations": map[string]any{"Application/deploy-app": own.generation}}))
}

func deployedShellCases(own *deployTenant) []deployCase {
	control := func(t *testing.T) {
		allowed(t, own.owner.get(t, "read the completed deployment", own.operation), http.StatusOK)
	}
	return []deployCase{
		{"GHSA-5cvm-v3wv-2gw3", control, func(t *testing.T) {
			denyDeployedField(t, own, "command", []string{"fixture-command"})
			catalogLacks(t, "workload shell", []string{"exec", "shell", "terminal"})
			hidden(t, own.owner.send(t, "reject a shell request", http.MethodPost, own.appPath()+"/exec", map[string]any{}, idempotent()))
		}},
		{"GHSA-9f4v-6m79-92m8", control, func(t *testing.T) {
			catalogLacks(t, "server command relay", []string{"relay", "exec", "terminal"})
			hidden(t, own.owner.send(t, "reject a server execution request", http.MethodPost,
				own.orgPath()+"/servers/"+own.node.server.String()+"/exec", map[string]any{}, idempotent()))
		}},
	}
}

func deployedUnsupportedCases(own *deployTenant, deployed []deployCase) []deployCase {
	cases := deployedShellCases(own)
	for _, tc := range deployed {
		if tc.id != "GHSA-9889-w3j8-rm22" {
			continue
		}
		cases = append(cases, deployCase{tc.id, tc.control, func(t *testing.T) {
			catalogLacks(t, "raw credential export", []string{"credentials", "reveal"})
			hidden(t, own.owner.get(t, "reject a raw credential read",
				own.orgPath()+"/secret-refs/"+own.secret+"/value"))
			tc.denied(t)
		}})
	}
	return cases
}
