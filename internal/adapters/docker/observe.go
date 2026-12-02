package docker

import (
	"context"
	"encoding/hex"
	"slices"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

func (e *Executor) Observe(ctx context.Context, target work.TargetRef, resource work.ResourceRef) (runtime.Observation, error) {
	if target != e.target || resource.ID == (work.ID{}) {
		return runtime.Observation{}, policy()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	items, err := e.ownedReplicas(ctx, resource.ID)
	if err != nil {
		return runtime.Observation{}, err
	}
	result := runtime.Observation{Target: target, Resource: work.ResourceRef{ID: resource.ID}}
	for _, item := range items {
		replica, err := observedReplica(resource.ID, item)
		if err != nil {
			return runtime.Observation{}, err
		}
		result.Docker = append(result.Docker, replica)
	}
	slices.SortFunc(result.Docker, func(a, b runtime.DockerReplica) int {
		if a.Resource.Fence != b.Resource.Fence {
			if a.Resource.Fence > b.Resource.Fence {
				return -1
			}
			return 1
		}
		return slices.Compare(a.RevisionID[:], b.RevisionID[:])
	})
	if len(result.Docker) != 0 {
		result.Resource = result.Docker[0].Resource
		result.RevisionID = result.Docker[0].RevisionID
	}
	result.ObservedAt = time.Now()
	return result, nil
}

func (e *Executor) ownedReplicas(ctx context.Context, resource work.ID) ([]container.InspectResponse, error) {
	labels := map[string]string{ownerLabel: e.installation.String(), targetLabel: e.target.TargetID.String(), resourceLabel: resource.String()}
	list, err := e.engine.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: labelFilters(labels)})
	if err != nil {
		return nil, unknown(ctx)
	}
	items := make([]container.InspectResponse, 0, len(list.Items))
	for _, summary := range list.Items {
		item, err := e.inspectContainer(ctx, summary.ID)
		if err != nil {
			return nil, err
		}
		if item.ID != "" && labelsMatch(item.Config.Labels, labels) {
			items = append(items, item)
		}
	}
	return items, nil
}

func (e *Executor) inspectContainer(ctx context.Context, name string) (container.InspectResponse, error) {
	result, err := e.engine.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	if err != nil || result.Container.ID == "" || result.Container.Config == nil || result.Container.State == nil {
		return container.InspectResponse{}, unknown(ctx)
	}
	return result.Container, nil
}

func observedReplica(resource work.ID, item container.InspectResponse) (runtime.DockerReplica, error) {
	labels := item.Config.Labels
	generation, genErr := strconv.ParseUint(labels[genLabel], 10, 64)
	fence, fenceErr := strconv.ParseUint(labels[fenceLabel], 10, 64)
	port, portErr := strconv.ParseUint(labels[portLabel], 10, 16)
	revision, idErr := work.ParseID(labels[revisionLabel])
	digest, digestErr := hex.DecodeString(labels[digestLabel])
	if genErr != nil || fenceErr != nil || portErr != nil || idErr != nil || digestErr != nil ||
		generation == 0 || fence == 0 || port == 0 || len(digest) != len(work.Digest{}) {
		return runtime.DockerReplica{}, policy()
	}
	replica := runtime.DockerReplica{
		Resource:   work.ResourceRef{ID: resource, Generation: work.Generation(generation), Fence: work.ResourceFence(fence)},
		RevisionID: revision, ImageDigest: work.Digest(digest), Port: uint16(port),
		Running: item.State.Status == container.StateRunning,
	}
	if replica.Running && item.NetworkSettings != nil && len(item.NetworkSettings.Networks) == 1 {
		for _, endpoint := range item.NetworkSettings.Networks {
			if endpoint != nil && endpoint.IPAddress.IsValid() {
				replica.Address = endpoint.IPAddress.String()
			}
		}
	}
	return replica, nil
}

func checkReplicas(items []container.InspectResponse, input runtime.ResolvedPlacement) error {
	expected := resourceLabels(input)
	for _, item := range items {
		if !labelsMatch(item.Config.Labels, expected) {
			return conflict()
		}
		replica, err := observedReplica(input.Resource.ID, item)
		if err != nil {
			return err
		}
		if replica.Resource.Generation > input.Resource.Generation || replica.Resource.Fence > input.Resource.Fence {
			return errcode.AGENT003
		}
	}
	return nil
}
