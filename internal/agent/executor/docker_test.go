package executor

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestSignedDockerRevisionRejectsRuntimeVersionSubstitution(t *testing.T) {
	cluster, wire := clusterRevisionFixture(t)
	cluster.Target.Kind = work.RuntimeDocker
	wire.TargetKind, wire.Role = workcodec.ServerTarget, workcodec.WorkloadRole
	wire.Scope = workcodec.EnvironmentWorkScope
	wire.ProjectId, wire.EnvironmentId = (work.ID{15}).String(), (work.ID{16}).String()
	ref := work.RuntimeSecret{Key: "API_TOKEN", Version: work.ID{18}}
	_, raw, err := workcodec.PrepareDockerRevision(workcodec.DockerRevisionInput{
		Application: work.ID{17}, Service: runtimeFixtureResource, Placement: work.ID{19}, Revision: work.ID{20},
		Port: 8080, Repository: "registry.example.com/team/web", ImageDigest: work.Digest{6}, Secrets: []work.RuntimeSecret{ref},
	})
	if err != nil {
		t.Fatal(err)
	}
	wire.Input, err = workcodec.DecodeEnvelopeInput(raw)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	digestFixture(t, wire)
	preimage, err := workcodec.SigningInput(wire)
	if err != nil {
		t.Fatal(err)
	}
	wire.Signature = ed25519.Sign(private, preimage)
	binder := DockerRevisionBinder{Target: cluster.Target, Installation: cluster.Installation,
		Verify: func(_ context.Context, _ string, message, signature []byte) error {
			if ed25519.Verify(public, message, signature) {
				return nil
			}
			return workcodec.ErrWorkDenied
		}}
	bound, err := binder.Bind(t.Context(), wire)
	if err != nil {
		t.Fatal(err)
	}
	values := bound.Action().(runtime.DockerAction).Placement().Docker.Secrets
	if len(values) != 1 || values[0] != ref {
		t.Fatal("실행기가 서명된 시크릿 버전을 받지 못했습니다")
	}
	wire.Input.GetEnsureRevision().Secrets[0].VersionId = (work.ID{21}).String()
	digestFixture(t, wire)
	if _, err := binder.Bind(t.Context(), wire); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatal("다른 시크릿 버전으로 바꾼 실행 봉투가 허용됐습니다")
	}
}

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
