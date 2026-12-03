package agentwire

import agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"

func SetNodeRoles(h *Hello, runtime string, roles []string) error {
	switch runtime {
	case "docker", "swarm":
		h.TargetKind = agentv1.TargetKind_TARGET_KIND_SERVER
	case "kubernetes":
		h.TargetKind = agentv1.TargetKind_TARGET_KIND_CLUSTER
	default:
		return ErrFrame
	}
	for _, role := range roles {
		switch role {
		case "workload":
			h.Roles = append(h.Roles, agentv1.AgentRole_AGENT_ROLE_WORKLOAD)
		case "edge":
			h.Roles = append(h.Roles, agentv1.AgentRole_AGENT_ROLE_EDGE)
		case "builder":
			h.Roles = append(h.Roles, agentv1.AgentRole_AGENT_ROLE_BUILDER)
		case "cluster-connector":
			h.Roles = append(h.Roles, agentv1.AgentRole_AGENT_ROLE_CLUSTER_CONNECTOR)
		default:
			return ErrFrame
		}
	}
	return nil
}

func ReceiptPhaseFromDB(phase string) agentv1.ReceiptPhase {
	switch phase {
	case "Accepted":
		return Accepted
	case "Completed":
		return Completed
	case "Rejected":
		return Rejected
	case "ResultUnknown":
		return ResultUnknown
	default:
		return UnspecifiedReceipt
	}
}
