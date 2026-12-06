package bootstrap

import (
	"fmt"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestDockerSecretMaterialConsumedOnlyByExactRevisionScope(t *testing.T) {
	runtimeNode := &imagePullRuntime{runtimeSecrets: make(map[runtimeSecretKey]*heldRuntimeSecret)}
	t.Cleanup(runtimeNode.clear)
	install, org, project, env := work.ID{1}, work.ID{2}, work.ID{3}, work.ID{4}
	target := work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{5}, AgentID: work.ID{6}}
	resource := work.ResourceRef{ID: work.ID{7}, Generation: 1, Fence: 2}
	step := work.WorkKey{InstallationID: install, OrganizationID: org, OperationID: work.ID{8}, TargetID: target.TargetID, Step: 4}
	ref := work.RuntimeSecret{Key: "API_TOKEN", Version: work.ID{9}}
	scope := runtimeSecretScope{key: step, agent: target.AgentID, resource: resource.ID, gen: resource.Generation,
		scope: workcodec.BuildScope{Project: project, Environment: env, Trust: 1, Enrollment: 1}}
	spec := &runtime.DockerPlacement{InstallationID: install, OrganizationID: org, EnvironmentID: env,
		Operation: runtime.DockerEnsure, Port: 8080, Replicas: 1, Repository: "registry.example.com/team/web",
		SecretScope: runtime.DockerSecretScope{Project: project, Trust: 1, Enrollment: 1}, Secrets: []work.RuntimeSecret{ref}}
	placement := runtime.ResolvedPlacement{Target: target, Resource: resource, RevisionID: work.ID{10}, ApplicationID: work.ID{11},
		ImageDigest: work.Digest{1}, Docker: spec}
	action, err := runtime.NewDockerAction(placement)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := runtime.BindVerifiedEnvelope(step, target, action, work.Digest{2})
	if err != nil {
		t.Fatal(err)
	}
	if err := runtimeNode.holdRuntimeSecret(runtimeSecretKey{scope, ref}, 1, signed); err != nil {
		t.Fatal(err)
	}
	mismatched := action.Placement()
	mismatched.Docker.Secrets[0].Version = work.ID{12}
	if values := runtimeNode.takeRuntimeSecrets(signed, mismatched); len(values) != 0 {
		t.Fatal("다른 시크릿 버전이 전달된 값을 받았습니다")
	}
	values := runtimeNode.takeRuntimeSecrets(signed, placement)
	if len(values) != 1 || values[0].envelope.Digest() != signed.Digest() {
		t.Fatal("일치하는 실행 단계가 전달된 값을 받지 못했습니다")
	}
	if repeated := runtimeNode.takeRuntimeSecrets(signed, placement); len(repeated) != 0 {
		t.Fatal("시크릿 시도가 값을 다시 소비했습니다")
	}
}

func TestDockerStagesMaximumSecretsAcrossPlaintextWindow(t *testing.T) {
	node := &imagePullRuntime{runtimeSecrets: make(map[runtimeSecretKey]*heldRuntimeSecret)}
	t.Cleanup(node.clear)
	key := work.WorkKey{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, OperationID: work.ID{3}, TargetID: work.ID{4}, Step: 4}
	target := work.TargetRef{Kind: work.RuntimeDocker, TargetID: key.TargetID, AgentID: work.ID{5}}
	resource := work.ResourceRef{ID: work.ID{6}, Generation: 1, Fence: work.MaxRuntimeSecrets + 1}
	scope := runtimeSecretScope{key: key, agent: target.AgentID, resource: resource.ID, gen: resource.Generation,
		scope: workcodec.BuildScope{Project: work.ID{7}, Environment: work.ID{8}, Trust: 1, Enrollment: 1}}
	refs := make([]work.RuntimeSecret, work.MaxRuntimeSecrets)
	for i := range refs {
		refs[i] = work.RuntimeSecret{Key: fmt.Sprintf("TOKEN_%03d", i), Version: work.ID{9}}
		step, ok := work.DockerSecretStep(key.Step, i)
		if !ok {
			t.Fatal("승인된 시크릿 개수에 전달 단계를 배정할 수 없습니다")
		}
		deliveryKey := key
		deliveryKey.Step = step
		sealed, err := runtime.BindVerifiedEnvelope(deliveryKey, target,
			workcodec.DockerSecretDelivery{Ref: refs[i], Sealed: []byte("sealed fixture")}, work.Digest{1})
		if err != nil {
			t.Fatal(err)
		}
		cacheKey := runtimeSecretKey{scope, refs[i]}
		if err := node.holdRuntimeSecret(cacheKey, work.ResourceFence(i+1), sealed); err != nil {
			t.Fatal(err)
		}
		node.mu.Lock()
		node.runtimeSecrets[cacheKey].expires = node.runtimeSecrets[cacheKey].expires.Add(-time.Duration(len(refs)-i) * time.Second)
		node.mu.Unlock()
	}
	placement := runtime.ResolvedPlacement{Target: target, Resource: resource, ApplicationID: work.ID{10}, RevisionID: work.ID{11}, ImageDigest: work.Digest{12},
		Docker: &runtime.DockerPlacement{InstallationID: key.InstallationID, OrganizationID: key.OrganizationID, EnvironmentID: scope.scope.Environment,
			Operation: runtime.DockerEnsure, Port: 8080, Replicas: 1, Repository: "registry.example.com/team/web", Secrets: refs,
			SecretScope: runtime.DockerSecretScope{Project: scope.scope.Project, Trust: 1, Enrollment: 1}}}
	action, err := runtime.NewDockerAction(placement)
	if err != nil {
		t.Fatal(err)
	}
	ensure, err := runtime.BindVerifiedEnvelope(key, target, action, work.Digest{2})
	if err != nil {
		t.Fatal(err)
	}
	if got := node.takeRuntimeSecrets(ensure, placement); len(got) != len(refs) {
		t.Fatalf("120초를 넘긴 전달에서 확보한 봉인물 %d개, 기대 %d개", len(got), len(refs))
	}
}
