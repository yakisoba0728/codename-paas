package rollout

import (
	"context"

	"github.com/codename-dev/codename/internal/domain/placement"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// DockerRelocationDispatch delivers signed work and returns its verified receipt.
type DockerRelocationDispatch func(context.Context, runtime.TargetRef, runtime.DockerAction) (runtime.Receipt, error)

type DockerRelocation struct {
	Placement placement.Request
	Move      placement.Relocation
	Approved  placement.RelocationPlan
	Current   runtime.ResolvedPlacement
	Resource  runtime.ResourceRef
}

// Execute checks the reviewed destination against current placement state. The
// reviewed loss of the source allows replacement to proceed while it is offline.
func (move DockerRelocation) Execute(ctx context.Context, snapshot placement.Snapshot, dispatch DockerRelocationDispatch) (runtime.Receipt, error) {
	current, err := placement.ResolveRelocation(move.Placement, snapshot, move.Move)
	if err != nil {
		return runtime.Receipt{}, err
	}
	if current != move.Approved || current.Previous.Target != move.Current.Target {
		return runtime.Receipt{}, errcode.RES002
	}
	retire, ensure, err := move.actions(current)
	if err != nil {
		return runtime.Receipt{}, err
	}
	if dispatch == nil {
		return runtime.Receipt{}, errcode.RUN002
	}
	if current.ConfirmedLostHost == (runtime.ID{}) {
		if _, err := dispatchRelocation(ctx, dispatch, current.Previous.Target, retire); err != nil {
			return runtime.Receipt{}, err
		}
	}
	return dispatchRelocation(ctx, dispatch, current.Replacement.Target, ensure)
}

// RetireReturned fences a recovered source after the approved replacement has been observed.
func (move DockerRelocation) RetireReturned(ctx context.Context, replacement runtime.Receipt, dispatch DockerRelocationDispatch) (runtime.Receipt, error) {
	source := move.Approved.Previous
	if move.Approved.ConfirmedLostHost == (runtime.ID{}) || move.Approved.ConfirmedLostHost != source.HostID ||
		move.Move.ConfirmedLostHost != source.HostID || source.Target != move.Current.Target || dispatch == nil ||
		replacement.Outcome != runtime.OutcomeObserved || replacement.Resource != move.Resource || replacement.ObservedAt.IsZero() {
		return runtime.Receipt{}, errcode.WORK002
	}
	retire, _, err := move.actions(move.Approved)
	if err != nil {
		return runtime.Receipt{}, err
	}
	return dispatchRelocation(ctx, dispatch, source.Target, retire)
}

func (move DockerRelocation) actions(plan placement.RelocationPlan) (runtime.DockerAction, runtime.DockerAction, error) {
	if !move.Current.ValidRuntimePlacement() || move.Current.Docker == nil || len(move.Current.Docker.Volumes) != 0 ||
		move.Resource.ID != move.Current.Resource.ID || move.Resource.Generation <= move.Current.Resource.Generation ||
		move.Resource.Fence <= move.Current.Resource.Fence {
		return runtime.DockerAction{}, runtime.DockerAction{}, errcode.RUN002
	}
	input := move.Current
	input.Resource = move.Resource
	docker := *input.Docker
	input.Docker = &docker
	docker.Operation = runtime.DockerRetire
	retire, err := runtime.NewDockerAction(input)
	if err != nil {
		return runtime.DockerAction{}, runtime.DockerAction{}, err
	}
	input.Target = plan.Replacement.Target
	docker.Operation = runtime.DockerEnsure
	ensure, err := runtime.NewDockerAction(input)
	return retire, ensure, err
}

func dispatchRelocation(ctx context.Context, dispatch DockerRelocationDispatch, target runtime.TargetRef, action runtime.DockerAction) (runtime.Receipt, error) {
	if err := ctx.Err(); err != nil {
		return runtime.Receipt{}, err
	}
	receipt, err := dispatch(ctx, target, action)
	if err != nil {
		return receipt, err
	}
	if receipt.Outcome != runtime.OutcomeObserved || receipt.Resource != action.Resource() || receipt.ObservedAt.IsZero() {
		return receipt, errcode.WORK002
	}
	return receipt, nil
}
