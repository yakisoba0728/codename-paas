package model

const (
	PlanProviderAccountRevoke Action = "planProviderAccountRevoke"
	PlanUserAccountDelete     Action = "planUserAccountDelete"
	PlanAgentRevoke           Action = "planAgentRevoke"
	PlanClusterRemove         Action = "planClusterRemove"
	PlanServerAdd             Action = "planServerAdd"
	PlanServerEdit            Action = "planServerEdit"
	PlanServerRemove          Action = "planServerRemove"
	PlanClusterConnect        Action = "planClusterConnect"
	PlanPlacementGroupSet     Action = "planPlacementGroupSet"
)

func FleetRemovalPlan(action Action) bool {
	return action == PlanServerRemove || action == PlanClusterRemove
}

func CheckpointRevocationPlan(action Action) bool {
	return action == PlanProviderAccountRevoke || action == PlanUserAccountDelete
}

func FleetPlan(action Action) bool {
	switch action {
	case PlanProviderAccountRevoke, PlanUserAccountDelete, PlanAgentRevoke, PlanClusterRemove, PlanServerAdd, PlanServerEdit, PlanServerRemove, PlanClusterConnect, PlanPlacementGroupSet:
		return true
	default:
		return false
	}
}
