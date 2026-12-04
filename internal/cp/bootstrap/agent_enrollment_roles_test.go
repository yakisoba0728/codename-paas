package bootstrap

import (
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// TestEveryAgentRoleEnrollsWithTheScopeOfItsToken keeps the first enrollment of every agent role
// possible (D-028, R6): the request of a server's workload, edge or builder agent, or of a cluster's
// connector, names the target kind and the role that its token's enrollment row names, so the signer's
// scope check accepts it. A request for the other target kind, for two roles or for none names no target.
func TestEveryAgentRoleEnrollsWithTheScopeOfItsToken(t *testing.T) {
	authority := agentAuthority{installation: work.ID{1}}
	for _, role := range []struct {
		runtime string
		names   []string
		kind    trust.TargetKind
		wire    agentwire.AgentRole
		agent   work.AgentRole
	}{
		{"docker", []string{"workload"}, trust.Server, agentwire.WorkloadRole, work.RoleWorkload},
		{"docker", []string{"edge"}, trust.Server, agentwire.EdgeRole, work.RoleEdge},
		{"docker", []string{"builder"}, trust.Server, agentwire.BuilderRole, work.RoleBuilder},
		{"kubernetes", []string{"cluster-connector"}, trust.Cluster, agentwire.ClusterConnector, work.RoleClusterConnector},
	} {
		target := agentwire.ServerTarget
		if role.kind == trust.Cluster {
			target = agentwire.ClusterTarget
		}
		kind, agent := enrollmentTarget(&agentwire.EnrollmentRequest{TargetKind: target, Roles: []agentwire.AgentRole{role.wire}})
		token := registryTx{authority: authority, row: postgres.AgentEnrollmentRow{
			Org: work.ID{2}, Target: work.ID{4}, Runtime: role.runtime, Roles: role.names, Trust: 1}}.scope()
		request := trust.EnrollmentScope{
			Target: trust.Target{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, TargetID: work.ID{4}, Kind: kind},
			Roles:  []work.AgentRole{agent}, TrustGeneration: 1,
		}
		if kind != role.kind || agent != role.agent || !token.Matches(request) {
			t.Fatalf("the enrollment of a %v agent names %v %v, and its token %+v", role.names, kind, agent, token)
		}
	}
	for _, request := range []*agentwire.EnrollmentRequest{
		{TargetKind: agentwire.ClusterTarget, Roles: []agentwire.AgentRole{agentwire.BuilderRole}},
		{TargetKind: agentwire.ServerTarget, Roles: []agentwire.AgentRole{agentwire.ClusterConnector}},
		{TargetKind: agentwire.ServerTarget, Roles: []agentwire.AgentRole{agentwire.WorkloadRole, agentwire.BuilderRole}},
		{TargetKind: agentwire.ServerTarget},
	} {
		if kind, _ := enrollmentTarget(request); kind != 0 {
			t.Fatalf("the enrollment of %v %v names a target", request.GetTargetKind(), request.GetRoles())
		}
	}
}
