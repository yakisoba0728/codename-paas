package releases

import (
	"math"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

// Next persists the command before it can be submitted. Redelivery uses the same token.
func (s *State) Next(operation work.ID) (Command, bool, error) {
	r := s.Run
	if r == nil || r.Plan.OperationID != operation {
		return Command{}, false, errcode.AGENT003
	}
	if r.Status != Pending {
		return Command{}, false, nil
	}
	if r.Current != nil {
		return *r.Current, true, nil
	}
	deployment := r.Plan.Deployments[r.PlacementIndex]
	target := deployment.Targets[r.TargetIndex]
	prior := s.Placements[deployment.PlacementID].Targets[target.Ref.TargetID]
	phase, sequence, err := r.nextPosition(target.Ref.Kind)
	if err != nil {
		return Command{}, false, err
	}
	previous, previousOrdinal := prior.Serving, prior.AppliedOrdinal
	if phase != Prepare {
		previous, previousOrdinal = r.Previous, r.PreviousOrdinal
	}
	var ordinal uint64
	if r.Plan.Restart {
		ordinal = r.RestartOrdinals[deployment.PlacementID]
	} else if previous == deployment.Revision {
		ordinal = previousOrdinal
	}
	ref := work.ResourceRef{ID: target.ResourceID, Generation: r.Plan.Generation, Fence: r.Plan.Fence}
	command := Command{
		Token: Token{OperationID: operation, Sequence: sequence,
			Target: target.Ref, Resource: ref, Phase: phase},
		PlacementID: deployment.PlacementID, Desired: deployment.Revision, Previous: previous, Exclusive: target.Exclusive,
		Restart: r.Plan.Restart, Ordinal: ordinal, PreviousOrdinal: previousOrdinal,
	}
	if phase == Restore {
		command.Ordinal, command.PreviousOrdinal = previousOrdinal, ordinal
	}
	if phase == Prepare {
		r.Previous, r.PreviousOrdinal = previous, previousOrdinal
	}
	r.setRetiring(&command, previous)
	r.Current = &command
	return command, true, nil
}

func (r *Run) nextPosition(kind work.RuntimeKind) (Phase, work.StepNumber, error) {
	if len(r.Results) == 0 {
		return Prepare, 1, nil
	}
	result := r.Results[len(r.Results)-1]
	last := result.Token
	if last.Sequence == math.MaxUint32 {
		return 0, 0, errcode.WORK001
	}
	if r.Discarding {
		// The candidate never reached its shift. Its retirement takes the
		// target's planned Drain step, so the steps between stay unissued.
		skipped := map[Phase]work.StepNumber{Prepare: 3, Verify: 2}[last.Phase]
		if skipped == 0 || last.Target.Kind != work.RuntimeDocker || last.Sequence > math.MaxUint32-skipped {
			return 0, 0, errcode.WORK001
		}
		return Drain, last.Sequence + skipped, nil
	}
	phase := Prepare
	if r.Plan.Restart && last.Target.Kind == work.RuntimeKubernetes {
		if result.Effect == Failed && last.Phase == Prepare {
			phase = Restore
		}
	} else {
		phase = r.nextPhase(last, kind)
	}
	return phase, last.Sequence + 1, nil
}

func (r *Run) setRetiring(command *Command, previous Revision) {
	if command.Token.Phase != Drain && command.Token.Phase != Retire {
		return
	}
	if r.Discarding {
		command.Retiring, command.Discard = command.Desired, true
		return
	}
	if r.Restoring {
		command.Retiring = command.Desired
		return
	}
	if previous != command.Desired || command.Ordinal != command.PreviousOrdinal {
		command.Retiring = previous
	}
}

func (r *Run) nextPhase(last Token, kind work.RuntimeKind) Phase {
	if last.Phase == Retire || (last.Phase == Drain && last.Target.Kind != work.RuntimeKubernetes) {
		return Prepare
	}
	if kind != work.RuntimeKubernetes {
		return last.Phase + 1
	}
	switch last.Phase {
	case Shift:
		return VerifyServing
	case VerifyServing:
		if r.Restoring {
			return RestoreSelector
		}
		return Drain
	case RestoreSelector:
		return Drain
	case Drain:
		return Retire
	case Prepare, Verify, Retire, Restore:
	}
	return last.Phase + 1
}

func (s *State) Record(result Result) error {
	r := s.Run
	if r == nil || result.Token.OperationID != r.Plan.OperationID {
		return errcode.AGENT003
	}
	if result.Effect < Succeeded || result.Effect > Unknown || result.ObservedAt.IsZero() {
		return errcode.RUN002
	}
	if r.Current == nil || result.Token != r.Current.Token {
		if slices.ContainsFunc(r.Results, func(prior Result) bool {
			return prior.Token == result.Token && prior.Effect == result.Effect && prior.PreviousStopped == result.PreviousStopped &&
				prior.Completed == result.Completed
		}) {
			return nil
		}
		return errcode.WORK001
	}
	if result.PreviousStopped && (!r.Current.Exclusive || result.Token.Phase != Prepare || result.Effect != Failed) {
		return errcode.WORK001
	}
	if r.UncertainAt.After(result.ObservedAt) ||
		(!r.UncertainAt.IsZero() && r.UncertainAt.Equal(result.ObservedAt) && result.Effect != Unknown) {
		return errcode.WORK001
	}
	s.recordCurrent(result)
	return nil
}

func (s *State) recordCurrent(result Result) {
	r := s.Run
	command := *r.Current
	index := r.progressIndex()
	if !command.Discard {
		// A discard keeps the failed stage as the target's progress.
		r.Progress[index].Phase = result.Token.Phase
		r.Progress[index].Effect = result.Effect
	}
	r.Progress[index].ObservedAt = result.ObservedAt
	if result.Effect == Unknown || (result.Token.Phase == RestoreSelector && result.Effect == Failed) {
		r.Status, r.UncertainAt = EffectUnknown, result.ObservedAt
		return
	}

	r.Results = append(r.Results, result)
	r.Current, r.UncertainAt = nil, time.Time{}
	if command.Restart && command.Token.Target.Kind == work.RuntimeKubernetes &&
		command.Token.Phase == Prepare && result.Effect == Failed {
		r.Status = Pending
		return
	}
	if command.Token.Phase == Restore {
		r.Status = Unsuccessful
		if r.Shifted > 0 {
			r.Status = PartiallyApplied
		}
		if result.Effect == Failed {
			r.Status, r.UncertainAt, r.Current = EffectUnknown, result.ObservedAt, &command
			r.Results = r.Results[:len(r.Results)-1]
		}
		return
	}
	if command.Discard {
		s.settleDiscard(command, result.Effect)
		return
	}
	if result.Effect == Failed {
		switch {
		case discardable(command, result):
			s.retainFailedCandidate(command, false)
			r.Discarding, r.Status = true, Pending
		case result.Token.Phase != VerifyServing:
			s.retainFailedCandidate(command, result.PreviousStopped)
			r.fail()
		case command.Previous.valid() && command.Previous != command.Desired:
			r.Restoring, r.Status = true, Pending
		default:
			// No other revision served before the shift, so the selector stays.
			r.fail()
		}
		return
	}
	r.Status = Pending
	s.advance(command)
}

func (r *Run) progressIndex() int {
	index := r.TargetIndex
	for _, deployment := range r.Plan.Deployments[:r.PlacementIndex] {
		index += len(deployment.Targets)
	}
	return index
}

func (s *State) advance(command Command) {
	switch command.Token.Phase {
	case Prepare:
		if command.Restart && command.Token.Target.Kind == work.RuntimeKubernetes {
			s.updateTarget(command, func(target *TargetState) { target.AppliedOrdinal = command.Ordinal })
			s.Run.Shifted++
			s.completeTarget(command)
			return
		}
		s.updateTarget(command, func(target *TargetState) {
			retain(target, RetainedInstance{Revision: command.Desired, Operation: s.Run.Plan.OperationID}, command.Ordinal)
			if command.Exclusive && (command.Previous != command.Desired || command.PreviousOrdinal != command.Ordinal) {
				retain(target, RetainedInstance{Revision: command.Previous}, command.PreviousOrdinal)
				target.Serving = Revision{}
			}
		})
	case Verify, VerifyServing, Restore:
	case Shift:
		s.updateTarget(command, func(target *TargetState) {
			retain(target, RetainedInstance{Revision: target.Serving}, target.AppliedOrdinal)
			target.Serving, target.AppliedOrdinal = command.Desired, command.Ordinal
		})
		s.Run.Shifted++
	case RestoreSelector:
		s.updateTarget(command, func(target *TargetState) {
			retain(target, RetainedInstance{Revision: target.Serving}, target.AppliedOrdinal)
			target.Serving = command.Previous
		})
		s.Run.Shifted--
	case Drain:
		if command.Token.Target.Kind != work.RuntimeKubernetes {
			s.finishTarget(command)
		}
	case Retire:
		s.finishTarget(command)
	}
}

func (r *Run) fail() {
	r.Status = Unsuccessful
	if r.Shifted > 0 {
		r.Status = PartiallyApplied
	}
}

// discardable reports whether a failed stage left a separate Docker candidate
// instance behind: a Verify that ran out of time, or a Prepare the node
// completed with a failure code. A rejected Prepare had no effect. A candidate
// equal to the instance that served before this run only converged that
// instance, so it is never discarded. A restart keeps its own failure handling.
func discardable(command Command, result Result) bool {
	failedStage := result.Token.Phase == Verify ||
		(result.Token.Phase == Prepare && result.Completed && !result.PreviousStopped)
	return failedStage && !command.Restart && command.Token.Target.Kind == work.RuntimeDocker && command.Desired.valid() &&
		(command.Previous != command.Desired || command.PreviousOrdinal != command.Ordinal)
}

// settleDiscard ends the run after the failed candidate's retirement settles.
// Only a retired candidate leaves Retained. The last healthy revision and the
// serving instance stay as they were.
func (s *State) settleDiscard(command Command, effect Effect) {
	if effect == Succeeded {
		s.updateTarget(command, func(target *TargetState) {
			kind := command.Token.Target.Kind
			if target.Serving != command.Retiring || (kind != work.RuntimeKubernetes && target.AppliedOrdinal != command.retiredOrdinal()) {
				target.Retained = slices.DeleteFunc(target.Retained, func(r RetainedInstance) bool {
					return r.Is(kind, command.Retiring, command.retiredOrdinal())
				})
			}
		})
	}
	s.Run.fail()
}

func (s *State) finishTarget(command Command) {
	// Only instances this drain retired or that now serve leave Retained.
	// Another retained instance keeps its protection until it is retired.
	s.updateTarget(command, func(target *TargetState) {
		kind := command.Token.Target.Kind
		target.Retained = slices.DeleteFunc(target.Retained, func(r RetainedInstance) bool {
			return r.Is(kind, command.Retiring, command.retiredOrdinal()) || r.Is(kind, command.Desired, command.Ordinal) ||
				r.Is(kind, target.Serving, target.AppliedOrdinal)
		})
		if len(target.Retained) == 0 {
			target.Retained = nil
		}
	})
	if s.Run.Restoring {
		s.Run.Progress[s.Run.progressIndex()].Effect = Failed
		s.Run.fail()
		return
	}
	s.completeTarget(command)
}

// retainFailedCandidate keeps a failed candidate protected until it is
// retired, marked as this run's candidate. The serving instance an exclusive
// Prepare stopped is kept too, but it was routed before, so it is never
// recovered as a candidate.
func (s *State) retainFailedCandidate(command Command, previousStopped bool) {
	s.updateTarget(command, func(target *TargetState) {
		retain(target, RetainedInstance{Revision: command.Desired, Operation: s.Run.Plan.OperationID, Candidate: true}, command.Ordinal)
		if previousStopped {
			retain(target, RetainedInstance{Revision: target.Serving}, target.AppliedOrdinal)
			target.Serving = Revision{}
		}
	})
}

func (s *State) updateTarget(command Command, update func(*TargetState)) {
	if s.Placements == nil {
		s.Placements = make(map[work.ID]PlacementState)
	}
	placement := s.Placements[command.PlacementID]
	if placement.Targets == nil {
		placement.Targets = make(map[work.ID]TargetState)
	}
	// Keep the approved topology even if the first candidate fails.
	for _, target := range s.Run.Plan.Deployments[s.Run.PlacementIndex].Targets {
		if _, exists := placement.Targets[target.Ref.TargetID]; !exists {
			placement.Targets[target.Ref.TargetID] = TargetState{Target: target}
		}
	}
	id := command.Token.Target.TargetID
	state := placement.Targets[id]
	update(&state)
	placement.Targets[id] = state
	s.Placements[command.PlacementID] = placement
}

// retain keeps an instance at its ordinal. An element already kept for the
// same instance takes the newer facts: a failed candidate stays one.
func retain(target *TargetState, instance RetainedInstance, ordinal uint64) {
	if !instance.valid() {
		return
	}
	instance.RestartOrdinal = &ordinal
	kind := target.Target.Ref.Kind
	if i := slices.IndexFunc(target.Retained, func(r RetainedInstance) bool { return r.Is(kind, instance.Revision, ordinal) }); i >= 0 {
		kept := &target.Retained[i]
		if kept.RestartOrdinal == nil {
			kept.RestartOrdinal = instance.RestartOrdinal
		}
		if kept.Operation == (work.ID{}) {
			kept.Operation = instance.Operation
		}
		kept.Candidate = kept.Candidate || instance.Candidate
		return
	}
	target.Retained = append(target.Retained, instance)
}

// retiredOrdinal is the restart ordinal of the instance a Drain or Retire
// retires: the failed candidate for a discard, the previous instance otherwise.
func (c Command) retiredOrdinal() uint64 {
	if c.Discard {
		return c.Ordinal
	}
	return c.PreviousOrdinal
}

func (s *State) completeTarget(command Command) {
	r := s.Run
	deployment := r.Plan.Deployments[r.PlacementIndex]
	r.TargetIndex++
	if r.TargetIndex < len(deployment.Targets) {
		return
	}
	placement := s.Placements[command.PlacementID]
	if placement.LastHealthy != command.Desired {
		placement.LastHealthy, placement.PreviousHealthy = command.Desired, placement.LastHealthy
		s.Placements[command.PlacementID] = placement
	}
	r.TargetIndex = 0
	r.PlacementIndex++
	if r.PlacementIndex == len(r.Plan.Deployments) {
		r.Status = Successful
	}
}

// StopSettled ends a rollout once its caller has established that no effect can arrive.
func (s *State) StopSettled(operation work.ID, applied bool) error {
	r := s.Run
	if r == nil || r.Plan.OperationID != operation || (r.Status != Pending && r.Status != EffectUnknown) {
		return errcode.WORK002
	}
	r.Current, r.UncertainAt = nil, time.Time{}
	r.fail()
	if applied {
		r.Status = PartiallyApplied
	}
	return nil
}
