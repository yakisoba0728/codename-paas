package bootstrap

import (
	"errors"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// TestEveryAgentRoleReturnsWithItsApprovedIdentity keeps an expired node of every agent role
// recoverable (D-028 5항, A20): the RETURN intake answers it with the identity that the node was
// approved for, so the return request, the approval scope and the issued certificate keep its
// role and target kind. An identity without exactly one agent role, or of another trust
// generation, is denied.
func TestEveryAgentRoleReturnsWithItsApprovedIdentity(t *testing.T) {
	scope := postgres.AgentScope{Installation: work.ID{1}, Org: work.ID{2}, Agent: work.ID{3}}
	for _, approved := range []struct {
		names []string
		kind  trust.TargetKind
		role  work.AgentRole
	}{
		{[]string{"workload"}, trust.Server, work.RoleWorkload},
		{[]string{"edge"}, trust.Server, work.RoleEdge},
		{[]string{"builder"}, trust.Server, work.RoleBuilder},
		{[]string{"cluster-connector"}, trust.Cluster, work.RoleClusterConnector},
	} {
		node := agentAuthorityTx{scope: scope,
			row: postgres.AgentIdentityRow{Target: work.ID{4}, RoleNames: approved.names, Trust: 2, Enrollment: 5}}
		identity, err := node.returningNode(2)
		if err != nil || identity.Kind != approved.kind || !slices.Equal(identity.Roles, []work.AgentRole{approved.role}) ||
			identity.AgentID != scope.Agent || identity.TargetID != (work.ID{4}) || identity.OrganizationID != scope.Org ||
			identity.EnrollmentGeneration != 5 || identity.TrustGeneration != 2 {
			t.Fatalf("%v agent returned as %+v: %v", approved.names, identity, err)
		}
		if _, err := node.returningNode(1); !errors.Is(err, cpipc.ErrDenied) {
			t.Fatalf("%v agent returned under another trust generation: %v", approved.names, err)
		}
	}
	for _, names := range [][]string{nil, {"workload", "edge"}, {"operator"}} {
		node := agentAuthorityTx{scope: scope, row: postgres.AgentIdentityRow{Target: work.ID{4}, RoleNames: names, Trust: 2, Enrollment: 5}}
		if _, err := node.returningNode(2); !errors.Is(err, cpipc.ErrDenied) {
			t.Fatalf("an identity with roles %v returned: %v", names, err)
		}
	}
}
