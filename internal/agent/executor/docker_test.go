package executor

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestSignedDockerRevisionBinding(t *testing.T) {
	cluster, source := clusterRevisionFixture(t)
	cluster.Target.Kind = work.RuntimeDocker
	source.TargetKind, source.Role = workcodec.ServerTarget, workcodec.WorkloadRole
	source.Scope = workcodec.EnvironmentWorkScope
	source.ProjectId, source.EnvironmentId = (work.ID{15}).String(), (work.ID{16}).String()
	ensure := source.Input.GetEnsureRevision()
	ensure.ApplicationId = (work.ID{17}).String()
	ensure.KubernetesStage = workcodec.KubernetesStageUnspecified
	ensure.Settings = nil
	binder := DockerRevisionBinder{Target: cluster.Target, Installation: cluster.Installation, Verify: acceptFixtureSignature}
	digestFixture(t, source)
	envelope, err := binder.Bind(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	placement := envelope.Action().(runtime.DockerAction).Placement()
	if placement.Docker.EnvironmentID != (work.ID{16}) || placement.Docker.Port != 8080 || placement.Docker.Replicas != 1 ||
		placement.ApplicationID != (work.ID{17}) || placement.Resource.ID != runtimeFixtureResource {
		t.Fatalf("incorrect Docker placement: %+v", placement)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*workcodec.SignedEnvelope)
	}{
		{"edge role", func(w *workcodec.SignedEnvelope) { w.Role = workcodec.EdgeRole }},
		{"Kubernetes stage", func(w *workcodec.SignedEnvelope) {
			w.Input.GetEnsureRevision().KubernetesStage = workcodec.KubernetesPrepare
		}},
		{"different service", func(w *workcodec.SignedEnvelope) { w.Input.GetEnsureRevision().ServiceId = (work.ID{18}).String() }},
		{"invalid port", func(w *workcodec.SignedEnvelope) { w.Input.GetEnsureRevision().Ports[0].Port = 65537 }},
		{"unsupported UDP", func(w *workcodec.SignedEnvelope) { w.Input.GetEnsureRevision().Ports[0].Protocol = "UDP" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := workcodec.Clone(source)
			tc.mutate(wire)
			digestFixture(t, wire)
			if _, err := binder.Bind(t.Context(), wire); !errors.Is(err, workcodec.ErrWorkDenied) {
				t.Fatalf("unsuitable Docker work accepted: %v", err)
			}
		})
	}
}
