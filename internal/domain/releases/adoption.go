package releases

import (
	"slices"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

// AdoptConnector establishes the serving basis for a later rollout. It leaves
// the earlier command results intact because adoption did not execute them.
func (s *State) AdoptConnector(operation, placement, target, agent work.ID, serving Revision) error {
	run := s.Run
	if run == nil || run.Plan.OperationID != operation || !serving.valid() || agent == (work.ID{}) ||
		run.Current == nil || (run.Status != EffectUnknown && run.Status != Pending) {
		return errcode.RES002
	}
	current := run.Current
	if current.PlacementID != placement || current.Token.Target.Kind != work.RuntimeKubernetes || current.Token.Target.TargetID != target {
		return errcode.RES002
	}
	switch current.Token.Phase {
	case Shift, VerifyServing, RestoreSelector:
	case Prepare:
		if !current.Restart {
			return errcode.RES002
		}
	case Verify, Drain, Retire, Restore:
		return errcode.RES002
	default:
		return errcode.RES002
	}
	return s.setAdoptedServing(placement, target, agent, serving, 0)
}

func (s *State) AdoptDockerRoute(operation, placement, target work.ID, serving Revision, ordinal uint64) error {
	run := s.Run
	if run == nil || run.Plan.OperationID != operation || !serving.valid() || run.Current == nil ||
		(run.Status != EffectUnknown && run.Status != Pending) || run.Current.Token.Phase != Shift ||
		run.Current.PlacementID != placement || run.Current.Token.Target.Kind != work.RuntimeDocker ||
		run.Current.Token.Target.TargetID != target {
		return errcode.RES002
	}
	return s.setAdoptedServing(placement, target, run.Current.Token.Target.AgentID, serving, ordinal)
}

func (s *State) setAdoptedServing(placement, target, agent work.ID, serving Revision, ordinal uint64) error {
	run := s.Run
	if run.PlacementIndex < 0 || run.PlacementIndex >= len(run.Plan.Deployments) {
		return errcode.RES002
	}
	deployment := run.Plan.Deployments[run.PlacementIndex]
	if run.TargetIndex < 0 || run.TargetIndex >= len(deployment.Targets) {
		return errcode.RES002
	}
	spec := deployment.Targets[run.TargetIndex]
	spec.Ref.AgentID = agent
	if s.Placements == nil {
		s.Placements = make(map[work.ID]PlacementState)
	}
	basis := s.Placements[placement]
	if basis.Targets == nil {
		basis.Targets = make(map[work.ID]TargetState)
	}
	selected := basis.Targets[target]
	if selected.Serving.valid() && selected.Serving != serving && !slices.Contains(selected.Retained, selected.Serving) {
		selected.Retained = append(selected.Retained, selected.Serving)
	}
	if spec.Ref.Kind == work.RuntimeDocker || selected.Serving != serving {
		selected.AppliedOrdinal = ordinal
	}
	selected.Target, selected.Serving = spec, serving
	basis.Targets[target] = selected
	s.Placements[placement] = basis
	run.Current, run.Status = nil, PartiallyApplied
	return nil
}
