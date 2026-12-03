package agentwire

import (
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type CheckpointProof = agentv1.CheckpointProof
type ResourceWatermark = agentv1.ResourceWatermark
type NodeReportProof = agentv1.ReportProof

func SessionTime(at time.Time) *timestamppb.Timestamp { return workcodec.Timestamp(at) }

func SessionSigningInput(frame Message) ([]byte, error) { return workcodec.SigningInput(frame) }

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

func Watermark(resource work.ID, generation work.Generation) *ResourceWatermark {
	return &ResourceWatermark{ResourceId: resource.String(), MaxGeneration: uint64(generation)}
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
