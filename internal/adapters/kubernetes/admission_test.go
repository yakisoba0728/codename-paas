package kubernetes

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestAdmissionCapabilityFailsClosed(t *testing.T) {
	workload := admissionAPIPath + "/validatingadmissionpolicies/" + workloadPolicy
	serviceBinding := admissionAPIPath + "/validatingadmissionpolicybindings/" + servicePolicy
	for _, tc := range []struct {
		name, field string
		change      func(*apiFixture)
	}{
		{"below support floor", "kubernetes_version", func(api *apiFixture) { api.put("/version", `{"gitVersion":"v1.29.14+k3s1"}`) }},
		{"missing VAP API", "admission_api", func(api *apiFixture) { api.put(admissionAPIPath, "") }},
		{"missing policy", "admission_policy", func(api *apiFixture) { api.put(workload, "") }},
		{"ignore failures", "admission_policy", func(api *apiFixture) {
			api.put(workload, strings.Replace(api.objects[workload], `"failurePolicy":"Fail"`, `"failurePolicy":"Ignore"`, 1))
		}},
		{"warn-only binding", "admission_policy", func(api *apiFixture) {
			api.put(serviceBinding, strings.Replace(api.objects[serviceBinding], `"Deny"`, `"Warn"`, 1))
		}},
		{"wrong namespace", "admission_policy", func(api *apiFixture) {
			api.put(serviceBinding, strings.Replace(api.objects[serviceBinding], `"kubernetes.io/metadata.name":"fixture"`, `"kubernetes.io/metadata.name":"other"`, 1))
		}},
		{"permitted mutation", "admission_permissions", func(api *apiFixture) { api.mu.Lock(); defer api.mu.Unlock(); api.permissions = true }},
		{"missing dry-run denial", "admission_dry_run", func(api *apiFixture) { api.mu.Lock(); defer api.mu.Unlock(); api.allowDryRun = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			executor, api := fixtureExecutor(t, runtime.ProfileGateway)
			tc.change(api)
			capability, err := executor.VerifyCluster(t.Context(), executor.config.Target)
			if !errors.Is(err, errcode.RUN002) || !slices.ContainsFunc(capability.Diagnostics, func(d runtime.Diagnostic) bool { return d.Field == tc.field }) {
				t.Fatalf("expected %q diagnostic, got %+v, %v", tc.field, capability.Diagnostics, err)
			}
			receipt, err := executor.Apply(t.Context(), bound(t, executor, revisionAction(t, guardedRevision())))
			if !errors.Is(err, errcode.RUN002) || !errors.Is(err, runtime.ErrObservationOnly) || receipt.Outcome != runtime.OutcomeRejected {
				t.Fatalf("expected observation-only deployment rejection, got %+v, %v", receipt, err)
			}
			if writes, patches := api.counts(); writes != 0 || patches != 0 {
				t.Fatalf("expected no persistent writes, got %d creates, %d patches", writes, patches)
			}
		})
	}
}

func TestKubernetesVersionFloor(t *testing.T) {
	if !supportedVersion("v1.30.0+k3s1") || !supportedVersion("v1.37.2+k3s1") ||
		supportedVersion("v1.30.0-alpha.1") || supportedVersion("v1.29.14+k3s1") || supportedVersion("invalid") {
		t.Fatal("Kubernetes support must start at v1.30.0 GA")
	}
}
