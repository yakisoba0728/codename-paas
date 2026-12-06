package bootstrap

import (
	"testing"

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
	if err := runtimeNode.holdRuntimeSecret(runtimeSecretKey{scope, ref}, 1, []byte("docker-runtime-canary")); err != nil {
		t.Fatal(err)
	}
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
	mismatched := action.Placement()
	mismatched.Docker.Secrets[0].Version = work.ID{12}
	if values, _ := runtimeNode.takeRuntimeSecrets(signed, mismatched); len(values) != 0 {
		t.Fatal("다른 시크릿 버전이 전달된 값을 받았습니다")
	}
	values, _ := runtimeNode.takeRuntimeSecrets(signed, placement)
	if len(values) != 1 || values[0].Ref != ref {
		t.Fatal("일치하는 실행 단계가 전달된 값을 받지 못했습니다")
	}
	defer values[0].Value.Destroy()
	if repeated, _ := runtimeNode.takeRuntimeSecrets(signed, placement); len(repeated) != 0 {
		t.Fatal("시크릿 시도가 값을 다시 소비했습니다")
	}
}
