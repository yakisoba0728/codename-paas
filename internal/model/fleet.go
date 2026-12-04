package model

const (
	PlanAgentRevoke       Action = "planAgentRevoke"
	PlanClusterRemove     Action = "planClusterRemove"
	PlanServerAdd         Action = "planServerAdd"
	PlanServerEdit        Action = "planServerEdit"
	PlanServerRemove      Action = "planServerRemove"
	PlanClusterConnect    Action = "planClusterConnect"
	PlanPlacementGroupSet Action = "planPlacementGroupSet"
)

func FleetRemovalPlan(action Action) bool {
	return action == PlanServerRemove || action == PlanClusterRemove
}

func FleetPlan(action Action) bool {
	switch action {
	case PlanAgentRevoke, PlanClusterRemove, PlanServerAdd, PlanServerEdit, PlanServerRemove, PlanClusterConnect, PlanPlacementGroupSet:
		return true
	default:
		return false
	}
}
