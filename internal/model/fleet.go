package model

const (
	PlanServerAdd         Action = "planServerAdd"
	PlanServerEdit        Action = "planServerEdit"
	PlanServerRemove      Action = "planServerRemove"
	PlanClusterConnect    Action = "planClusterConnect"
	PlanPlacementGroupSet Action = "planPlacementGroupSet"
)

func FleetPlan(action Action) bool {
	switch action {
	case PlanServerAdd, PlanServerEdit, PlanServerRemove, PlanClusterConnect, PlanPlacementGroupSet:
		return true
	default:
		return false
	}
}
