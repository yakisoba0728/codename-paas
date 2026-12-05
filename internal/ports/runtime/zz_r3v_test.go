package runtime

import (
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
)

func TestR3VRepositoryValidatorsDiverge(t *testing.T) {
	for _, repo := range []string{"library/nginx", "traefik/whoami", "registry.example:9999999/app", "a-./app", "registry.example/app"} {
		_, kerr := NewKubernetesRevision(KubernetesRevisionSpec{Ref: ResourceRef{ID: ID{1}, Generation: 1, Fence: 1}, RevisionID: ID{2}, Repository: repo, Digest: Digest{3}, Port: 80, Replicas: 1})
		k := kerr == nil
		_, derr := NewDockerAction(ResolvedPlacement{
			Resource:      ResourceRef{ID: ID{1}, Generation: 1, Fence: 1},
			Target:        TargetRef{Kind: work.RuntimeDocker, TargetID: ID{2}, AgentID: ID{3}},
			ApplicationID: ID{4}, RevisionID: ID{5}, ImageDigest: Digest{6},
			Docker: &DockerPlacement{InstallationID: ID{7}, OrganizationID: ID{8}, EnvironmentID: ID{9}, Operation: DockerEnsure, Repository: repo, Port: 80, Replicas: 1},
		})
		t.Logf("%-32s K.Valid=%-5v D.accepted=%v", repo, k, derr == nil)
		if k != (derr == nil) {
			t.Errorf("same OCI repository %q: K valid=%v, D valid=%v", repo, k, derr == nil)
		}
	}
}

func TestDockerMountPaths(t *testing.T) {
	in := ResolvedPlacement{
		Resource:      ResourceRef{ID: ID{1}, Generation: 1, Fence: 1},
		Target:        TargetRef{Kind: work.RuntimeDocker, TargetID: ID{2}, AgentID: ID{3}},
		ApplicationID: ID{4}, RevisionID: ID{5}, ImageDigest: Digest{6},
		Docker: &DockerPlacement{
			InstallationID: ID{7}, OrganizationID: ID{8}, EnvironmentID: ID{9}, Operation: DockerEnsure,
			Repository: "registry.example/app", Port: 8080, Replicas: 1,
		},
	}

	for _, tc := range []struct {
		path  string
		valid bool
	}{
		{"/var/lib/postgresql/data", true}, {"/var/lib/mysql", true}, {"/data/archive", true},
		{"/", false}, {"/proc/a", false}, {"/sys", false}, {"/dev/null", false},
		{"/run", false}, {"/run/secrets", false}, {WorkloadEntrypoint, false},
		{"/var/lib/../db", false}, {"relative/path", false}, {"/var//lib", false},
	} {
		in.Docker.Volumes = []DockerVolume{{ClaimID: ID{10}, PinnedTargetID: in.Target.TargetID, MountPath: tc.path}}
		if _, err := NewDockerAction(in); (err == nil) != tc.valid {
			t.Errorf("마운트 경로 %q, 허용 기대=%t, 오류=%v", tc.path, tc.valid, err)
		}
	}
	in.Docker.Volumes = []DockerVolume{
		{ClaimID: ID{10}, PinnedTargetID: in.Target.TargetID, MountPath: "/var/lib"},
		{ClaimID: ID{11}, PinnedTargetID: in.Target.TargetID, MountPath: "/var/lib/mysql"},
	}
	if _, err := NewDockerAction(in); err == nil {
		t.Fatal("서로 겹치는 경로 허용")
	}
}

func TestResolvedPlacementRequiresExactlyOneRuntime(t *testing.T) {
	p := ResolvedPlacement{
		Resource: ResourceRef{ID: ID{1}, Generation: 1, Fence: 1},
		Target:   TargetRef{Kind: work.RuntimeKubernetes, TargetID: ID{2}, AgentID: ID{3}},
		Docker:   &DockerPlacement{}, Kubernetes: &KubernetesPlacement{},
	}
	if p.ValidRuntimePlacement() {
		t.Fatal("K 작업에 다른 런타임의 배치도 함께 허용")
	}
	p.Docker = nil
	if !p.ValidRuntimePlacement() {
		t.Fatal("대상과 일치하는 단일 배치를 거부")
	}
}

func TestKubernetesActionConstructors(t *testing.T) {
	ref := ResourceRef{ID: ID{1}, Generation: 1, Fence: 1}
	ports := []KubernetesPort{{Name: "http", Port: 8080}}
	revision := KubernetesRevisionSpec{
		Ref: ref, RevisionID: ID{2}, Repository: "registry.example/app", Digest: Digest{3}, Ports: ports, Replicas: 1,
	}
	action, err := NewKubernetesRevision(revision)
	if err != nil {
		t.Fatal(err)
	}
	ports[0].Port = 0
	action.Spec().Ports[0].Port = 80
	if action.Kind() != work.ActionEnsureRevision || action.Spec().Ports[0].Port != 8080 {
		t.Fatal("수정된 입력 또는 조회 결과가 리비전 동작에 반영됨")
	}
	if invalid, err := NewKubernetesRevision(revision); err == nil || invalid.Kind() != 0 {
		t.Fatal("잘못된 포트를 허용")
	}
	route := KubernetesRouteSpec{Ref: ref, Placement: ID{3}, PortName: "http", Hostname: "app.example", Namespace: "apps",
		Parent: KubernetesGatewayParent{Name: "public", Namespace: "gateway", Listener: "https"}}
	if valid, err := NewKubernetesRoute(route); err != nil || valid.Kind() != work.ActionApplyRoute || valid.Spec() != route {
		t.Fatalf("유효한 K 라우트 거부: %v", err)
	}
	for name, change := range map[string]func(*KubernetesRouteSpec){
		"와일드카드 호스트":     func(s *KubernetesRouteSpec) { s.Hostname = "*.example" },
		"포트 이름 없음":      func(s *KubernetesRouteSpec) { s.PortName = "" },
		"배치 없음":         func(s *KubernetesRouteSpec) { s.Placement = ID{} },
		"제거에 백엔드":       func(s *KubernetesRouteSpec) { s.Remove = true },
		"네임스페이스 없음":     func(s *KubernetesRouteSpec) { s.Namespace = "" },
		"Gateway 없음":    func(s *KubernetesRouteSpec) { s.Parent.Name = "" },
		"listener 없음":   func(s *KubernetesRouteSpec) { s.Parent.Listener = "" },
		"Gateway NS 없음": func(s *KubernetesRouteSpec) { s.Parent.Namespace = "" },
	} {
		invalid := route
		change(&invalid)
		if action, err := NewKubernetesRoute(invalid); err == nil || action.Kind() != 0 {
			t.Fatalf("%s: 잘못된 K 라우트를 허용", name)
		}
	}
	removal := route
	removal.Remove, removal.Placement, removal.PortName = true, ID{}, ""
	if _, err := NewKubernetesRoute(removal); err != nil {
		t.Fatalf("백엔드 없는 제거 거부: %v", err)
	}
	if invalid, err := NewKubernetesRetirement(KubernetesRetirementSpec{Ref: ref, RevisionID: ID{2}, DrainTimeout: -1}); err == nil || invalid.Kind() != 0 {
		t.Fatal("잘못된 드레인 시간을 허용")
	}
}
