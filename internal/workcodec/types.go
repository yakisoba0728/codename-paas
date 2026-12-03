package workcodec

import (
	"strings"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
)

type WorkInput = agentv1.WorkInput

func InputAction(input *agentv1.WorkInput) (work.ActionKind, error) {
	if input == nil {
		return 0, ErrNonCanonical
	}
	message := input.ProtoReflect()
	field := message.WhichOneof(message.Descriptor().Oneofs().ByName("action"))
	if field == nil || !message.Get(field).Message().IsValid() {
		return 0, ErrNonCanonical
	}
	return actionKind(agentv1.Action(agentv1.Action_value["ACTION_"+strings.ToUpper(string(field.Name()))]))
}

func actionKind(action agentv1.Action) (work.ActionKind, error) {
	switch action {
	case agentv1.Action_ACTION_UNSPECIFIED:
		return 0, ErrNonCanonical
	case agentv1.Action_ACTION_ENSURE_REVISION:
		return work.ActionEnsureRevision, nil
	case agentv1.Action_ACTION_SET_REPLICAS:
		return work.ActionSetReplicas, nil
	case agentv1.Action_ACTION_RETIRE_REVISION:
		return work.ActionRetireRevision, nil
	case agentv1.Action_ACTION_ENSURE_VOLUME:
		return work.ActionEnsureVolume, nil
	case agentv1.Action_ACTION_APPLY_ROUTE:
		return work.ActionApplyRoute, nil
	case agentv1.Action_ACTION_RUN_BUILD:
		return work.ActionRunBuild, nil
	case agentv1.Action_ACTION_DELIVER_SECRET:
		return work.ActionDeliverSecret, nil
	case agentv1.Action_ACTION_APPLY_AGENT_UPGRADE:
		return work.ActionApplyAgentUpgrade, nil
	case agentv1.Action_ACTION_ENSURE_TUNNEL_CONNECTOR:
		return work.ActionEnsureTunnelConnector, nil
	case agentv1.Action_ACTION_RETIRE_TUNNEL_CONNECTOR:
		return work.ActionRetireTunnelConnector, nil
	default:
		return 0, ErrNonCanonical
	}
}

func ResourceCondition(condition agentv1.ResourceCondition) (work.ResourceCondition, error) {
	switch condition {
	case agentv1.ResourceCondition_RESOURCE_CONDITION_UNSPECIFIED:
		return 0, ErrNonCanonical
	case agentv1.ResourceCondition_RESOURCE_CONDITION_READY:
		return work.ResourceReady, nil
	case agentv1.ResourceCondition_RESOURCE_CONDITION_SERVING:
		return work.ResourceServing, nil
	case agentv1.ResourceCondition_RESOURCE_CONDITION_MISSING:
		return work.ResourceMissing, nil
	case agentv1.ResourceCondition_RESOURCE_CONDITION_ISOLATION_DEGRADED:
		return work.ResourceIsolationDegraded, nil
	default:
		return 0, ErrNonCanonical
	}
}
