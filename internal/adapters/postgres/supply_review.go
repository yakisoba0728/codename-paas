package postgres

import (
	"encoding/json"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func supplySubjectKind(action model.Action) string {
	switch string(action) {
	case string(ports.PlanBuildPoolSet):
		return "Organization"
	case string(ports.PlanRegistrySet):
		return "registry"
	case string(ports.PlanSourceConnect):
		return "source"
	case string(ports.PlanArtifactSubmit), string(ports.PlanSecretBind):
		return "Application"
	default:
		return "SecretRef"
	}
}

func supplyDifference(action model.Action, raw json.RawMessage, review PlanEvaluation) (*ports.PlanDifferenceRecord, error) {
	change := "replace"
	if review.Resource.Resource.Generation == 0 || action == ports.PlanArtifactSubmit {
		change = "add"
	}
	diff := &ports.PlanDifferenceRecord{Component: supplyComponent(action), Change: change}
	if action == ports.PlanSecretSet {
		var input ports.SupplySecretValuePlan
		if json.Unmarshal(raw, &input) != nil {
			return nil, errcode.PLATFORM001
		}
		diff.After = input.Key + " (" + string(input.Purpose) + ")"
		return diff, nil
	}
	if !json.Valid(raw) {
		return nil, errcode.PLATFORM001
	}
	diff.After = string(raw)
	return diff, nil
}

func supplyComponent(action model.Action) string {
	switch string(action) {
	case string(ports.PlanBuildPoolSet):
		return "buildPool"
	case string(ports.PlanRegistrySet):
		return "registry"
	case string(ports.PlanSourceConnect):
		return "source"
	case string(ports.PlanArtifactSubmit):
		return "artifact"
	case string(ports.PlanSecretBind):
		return "secretBinding"
	default:
		return "secretVersions"
	}
}

func presentedSupplySubject(action model.Action, id, org work.ID) work.ID {
	if action == ports.PlanBuildPoolSet {
		return org
	}
	return id
}
