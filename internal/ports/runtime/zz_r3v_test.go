package runtime

import (
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
)

func TestR3VRepositoryValidatorsDiverge(t *testing.T) {
	for _, repo := range []string{"library/nginx", "traefik/whoami", "registry.example:9999999/app", "a-./app", "registry.example/app"} {
		k := KubernetesRevision{Ref: ResourceRef{ID: ID{1}, Generation: 1, Fence: 1}, RevisionID: ID{2}, Repository: repo, Digest: Digest{3}, Port: 80, Replicas: 1}.Valid()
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
