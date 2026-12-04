package docker

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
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
	if err := e.checkTarget(target); err != nil {
		return runtime.Observation{}, err
	}
	if resource.ID == (work.ID{}) {
		return runtime.Observation{}, policy()
	}
	root, lock, err := e.lock(ctx)
	if err != nil {
		return runtime.Observation{}, err
	}
	defer func() { _ = root.Close(); _ = lock.Close() }()
	items, err := e.ownedReplicas(ctx, resource.ID)
	if err != nil {
		return runtime.Observation{}, err
	}
	applied, err := e.applied(ctx, root, resource.ID)
	if err != nil {
		return runtime.Observation{}, err
	}
	return e.observeReplicas(ctx, target, resource.ID, applied, items)
}

func (e *Executor) observeReplicas(ctx context.Context, target work.TargetRef, resource work.ID,
	applied runtime.AppliedResource, items []container.InspectResponse) (runtime.Observation, error) {
	result := runtime.Observation{
		Target: target, Applied: applied,
		Resource: work.ResourceRef{ID: resource, Generation: applied.Generation},
	}
	for _, item := range items {
		replica, err := observedReplica(resource, item)
		if err != nil {
			return runtime.Observation{}, err
		}
		uplink, verified, err := e.observeUplink(ctx, item, replica)
		if err != nil {
			return runtime.Observation{}, err
		}
		replica.Uplink = uplink
		if !verified {
			replica.InstanceID = ""
		}
		if replica.RevisionID == applied.RevisionID && replica.RestartOrdinal == applied.RestartOrdinal && applied.Generation != 0 {
			result.RevisionID = replica.RevisionID
			if e.replicaReady(ctx, item, replica) {
				result.Ready = true
				result.Conditions = []work.ResourceCondition{work.ResourceReady, work.ResourceServing}
			}
		}
		if applied.Generation == 0 && replica.Resource.Generation > result.Resource.Generation {
			result.Resource.Generation = replica.Resource.Generation
		}
		result.Docker = append(result.Docker, replica)
	}
	sortReplicas(result.Docker, applied)
	if result.RevisionID == (work.ID{}) && (applied.Generation != 0 || len(result.Docker) == 0) {
		result.Conditions = []work.ResourceCondition{work.ResourceMissing}
	}
	result.ObservedAt = time.Now()
	return result, nil
}

func sortReplicas(replicas []runtime.DockerReplica, current runtime.AppliedResource) {
	slices.SortFunc(replicas, func(a, b runtime.DockerReplica) int {
		aCurrent := a.RevisionID == current.RevisionID && a.RestartOrdinal == current.RestartOrdinal
		bCurrent := b.RevisionID == current.RevisionID && b.RestartOrdinal == current.RestartOrdinal
		switch {
		case aCurrent && !bCurrent:
			return -1
		case !aCurrent && bCurrent:
			return 1
		default:
			if a.RevisionID == b.RevisionID {
				return cmp.Compare(a.RestartOrdinal, b.RestartOrdinal)
			}
			return slices.Compare(a.RevisionID[:], b.RevisionID[:])
		}
	})
}

func (e *Executor) replicaReady(ctx context.Context, item container.InspectResponse, replica runtime.DockerReplica) bool {
	var health runtime.BackendHealth
	if value := item.Config.Labels[readinessLabel]; value != "" {
		if err := json.Unmarshal([]byte(value), &health); err != nil {
			return false
		}
	}
	return replica.Running && e.probeRevision(ctx, item, replica, health)
}

func (e *Executor) ready(ctx context.Context, replica runtime.DockerReplica) bool {
	if e.readiness == nil {
		return false
	}
	evidence, err := e.readiness(ctx, replica)
	return err == nil && evidence.Revision == replica.RevisionID &&
		evidence.Reachable && evidence.TLSValid && evidence.StatusCode >= 200 && evidence.StatusCode < 500
}

func (e *Executor) applied(ctx context.Context, root *os.Root, resource work.ID) (runtime.AppliedResource, error) {
	if e.appliedReader != nil {
		applied, err := e.appliedReader.LastApplied(ctx, resource)
		if err != nil {
			return runtime.AppliedResource{}, unknown(ctx)
		}
		return applied, nil
	}
	record, err := e.readFence(root, resource)
	return record.Applied, err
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
	spec, specErr := hex.DecodeString(labels[specLabel])
	ordinal, validOrdinal := instanceOrdinal(labels)
	if genErr != nil || fenceErr != nil || portErr != nil || idErr != nil || digestErr != nil ||
		!validOrdinal || specErr != nil || generation == 0 || fence == 0 || port == 0 ||
		len(digest) != len(work.Digest{}) || len(spec) != len(work.Digest{}) {
		return runtime.DockerReplica{}, policy()
	}
	placement, _ := work.ParseID(labels[placementLabel])
	slot, _ := strconv.ParseUint(labels[slotLabel], 10, 32)
	replica := runtime.DockerReplica{
		InstanceID: item.ID, PlacementID: placement, Slot: uint32(slot),
		Resource:   work.ResourceRef{ID: resource, Generation: work.Generation(generation), Fence: work.ResourceFence(fence)},
		RevisionID: revision, RestartOrdinal: ordinal, ImageDigest: work.Digest(digest), SpecDigest: work.Digest(spec), Port: uint16(port),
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

func (e *Executor) OwnedResources(ctx context.Context, target work.TargetRef) ([]runtime.ResourceRef, error) {
	if err := e.checkTarget(target); err != nil {
		return nil, err
	}
	root, lock, err := e.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close(); _ = lock.Close() }()
	labels := map[string]string{ownerLabel: e.installation.String(), targetLabel: target.TargetID.String()}
	list, err := e.engine.ContainerList(ctx, client.ContainerListOptions{Filters: labelFilters(labels).Add("label", resourceLabel)})
	if err != nil {
		return nil, unknown(ctx)
	}
	resources := make(map[work.ID]work.Generation)
	for _, item := range list.Items {
		if !labelsMatch(item.Labels, labels) {
			continue
		}
		id, idErr := work.ParseID(item.Labels[resourceLabel])
		generation, genErr := strconv.ParseUint(item.Labels[genLabel], 10, 64)
		if idErr != nil || genErr != nil || id == (work.ID{}) || generation == 0 {
			continue
		}
		resources[id] = max(resources[id], work.Generation(generation))
	}
	refs := make([]runtime.ResourceRef, 0, len(resources))
	for id, generation := range resources {
		refs = append(refs, runtime.ResourceRef{ID: id, Generation: generation})
	}
	slices.SortFunc(refs, func(a, b runtime.ResourceRef) int { return slices.Compare(a.ID[:], b.ID[:]) })
	return refs, nil
}
