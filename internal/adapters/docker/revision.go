package docker

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

func (e *Executor) ensureRevision(ctx context.Context, input runtime.ResolvedPlacement) error {
	current, err := e.targetContainer(ctx, input)
	if err != nil {
		return err
	}
	netw, err := e.inspectNetwork(ctx, input)
	if err != nil {
		return err
	}
	writers, err := e.volumeWriters(ctx, input, current.ID)
	if err != nil {
		return err
	}
	imageID, err := e.resolveImage(ctx, imageReference(input))
	if err != nil {
		return err
	}
	if current.ID != "" && !matchesContainer(current, input, netw.ID, imageID) {
		return conflict()
	}
	netID, err := e.ensureNetwork(ctx, input, netw.ID)
	if err != nil {
		return err
	}
	for _, volume := range input.Docker.Volumes {
		if err := e.ensureVolume(ctx, input, volume); err != nil {
			return err
		}
	}
	return e.cutover(ctx, input, current, netID, imageID, writers)
}

func (e *Executor) targetContainer(ctx context.Context, input runtime.ResolvedPlacement) (container.InspectResponse, error) {
	name := containerName(input)
	list, err := e.engine.ContainerList(ctx, client.ContainerListOptions{
		All: true, Filters: client.Filters{}.Add("name", "^/?"+name+"$"),
	})
	if err != nil {
		return container.InspectResponse{}, unknown(ctx)
	}
	for _, summary := range list.Items {
		if slices.Contains(summary.Names, "/"+name) {
			return e.inspectOwnedContainer(ctx, input, summary.ID)
		}
	}
	return container.InspectResponse{}, nil
}

func (e *Executor) inspectOwnedContainer(ctx context.Context, input runtime.ResolvedPlacement, id string) (container.InspectResponse, error) {
	item, err := e.inspectContainer(ctx, id)
	if err != nil {
		return item, err
	}
	if !labelsMatch(item.Config.Labels, resourceLabels(input)) ||
		item.Config.Labels[revisionLabel] != input.RevisionID.String() ||
		item.Name != "/"+containerName(input) {
		return container.InspectResponse{}, conflict()
	}
	return item, nil
}

func (e *Executor) cutover(ctx context.Context, input runtime.ResolvedPlacement, current container.InspectResponse, netID, imageID string, writers []string) error {
	if current.ID == "" {
		var err error
		current, err = e.create(ctx, input, netID, imageID)
		if err != nil {
			return err
		}
	}
	for _, id := range writers {
		if err := e.stop(ctx, id); err != nil {
			return err
		}
	}
	if err := e.startRevision(ctx, input, current, netID, imageID); err != nil {
		if len(writers) == 1 {
			e.restoreWriter(ctx, input, current.ID, writers[0])
		}
		return err
	}
	return nil
}

func (e *Executor) startRevision(ctx context.Context, input runtime.ResolvedPlacement, current container.InspectResponse, netID, imageID string) error {
	if current.State.Status != container.StateRunning {
		if _, err := e.engine.ContainerStart(ctx, current.ID, client.ContainerStartOptions{}); err != nil {
			return unknown(ctx)
		}
	}
	observed, err := e.inspectContainer(ctx, current.ID)
	if err != nil {
		return err
	}
	if observed.State.Status != container.StateRunning || !matchesContainer(observed, input, netID, imageID) {
		return unknown(ctx)
	}
	if e.uplink != nil {
		return e.ensureUplink(ctx, input, observed, netID)
	}
	return nil
}

func (e *Executor) restoreWriter(ctx context.Context, input runtime.ResolvedPlacement, candidate, prior string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	defer cancel()
	if e.uplink != nil {
		_ = e.retireUplink(ctx, input)
	}
	if err := e.stop(ctx, candidate); err != nil {
		return
	}
	// Removing the candidate also fences a delayed Start by its old container ID.
	if _, err := e.engine.ContainerRemove(ctx, candidate, client.ContainerRemoveOptions{}); err != nil {
		return
	}
	_, _ = e.engine.ContainerStart(ctx, prior, client.ContainerStartOptions{})
}

func (e *Executor) create(ctx context.Context, input runtime.ResolvedPlacement, netID, imageID string) (container.InspectResponse, error) {
	mounts := make([]mount.Mount, 0, len(input.Docker.Volumes))
	for _, v := range input.Docker.Volumes {
		mounts = append(mounts, mount.Mount{Type: mount.TypeVolume, Source: volumeName(v.ClaimID), Target: v.MountPath})
	}
	port, _ := network.PortFrom(input.Docker.Port, network.TCP)
	labels := containerLabels(input)
	if e.uplink != nil {
		labels[uplinkEnabledLabel] = "true"
	}
	result, err := e.engine.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: containerName(input), Image: imageID,
		Config: &container.Config{
			User: strconv.Itoa(runtime.WorkloadUID) + ":" + strconv.Itoa(runtime.WorkloadGID), Labels: labels,
			ExposedPorts: network.PortSet{port: {}},
		},
		HostConfig: &container.HostConfig{
			NetworkMode: container.NetworkMode(netID), ReadonlyRootfs: true, CapDrop: []string{"ALL"},
			SecurityOpt: []string{"no-new-privileges=true"}, Mounts: mounts,
			RestartPolicy: container.RestartPolicy{Name: container.RestartPolicyDisabled},
		},
		NetworkingConfig: &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{
			netID: {NetworkID: netID},
		}},
	})
	if err != nil || result.ID == "" {
		return container.InspectResponse{}, unknown(ctx)
	}
	return e.inspectContainer(ctx, result.ID)
}

func matchesContainer(item container.InspectResponse, input runtime.ResolvedPlacement, netID, imageID string) bool {
	if netID == "" || item.Config.Labels[specLabel] != specDigest(input) || item.Image != imageID ||
		item.NetworkSettings == nil || len(item.NetworkSettings.Networks) != 1 {
		return false
	}
	for _, endpoint := range item.NetworkSettings.Networks {
		return endpoint != nil && endpoint.NetworkID == netID
	}
	return false
}

func (e *Executor) volumeWriters(ctx context.Context, input runtime.ResolvedPlacement, currentID string) ([]string, error) {
	var writers []string
	for _, spec := range input.Docker.Volumes {
		name := volumeName(spec.ClaimID)
		exists, err := e.inspectVolume(ctx, input, name, spec)
		if err != nil {
			return nil, err
		}
		if !exists {
			continue
		}
		id, err := e.volumeWriter(ctx, input, name, currentID)
		if err != nil {
			return nil, err
		}
		if id == "" {
			continue
		}
		if len(writers) != 0 && writers[0] != id {
			return nil, conflict()
		}
		writers = []string{id}
	}
	return writers, nil
}

func (e *Executor) volumeWriter(ctx context.Context, input runtime.ResolvedPlacement, name, currentID string) (string, error) {
	list, err := e.engine.ContainerList(ctx, client.ContainerListOptions{
		All: true, Filters: client.Filters{}.Add("volume", name),
	})
	if err != nil {
		return "", unknown(ctx)
	}
	var writer string
	for _, item := range list.Items {
		if !labelsMatch(item.Labels, resourceLabels(input)) {
			return "", conflict()
		}
		attached, err := e.inspectContainer(ctx, item.ID)
		if err != nil {
			return "", err
		}
		if !labelsMatch(attached.Config.Labels, resourceLabels(input)) {
			return "", conflict()
		}
		if !attached.State.Running && !attached.State.Restarting {
			continue
		}
		if writer != "" {
			return "", conflict()
		}
		writer = item.ID
	}
	if writer == currentID {
		return "", nil
	}
	return writer, nil
}

func (e *Executor) retire(ctx context.Context, input runtime.ResolvedPlacement) error {
	item, err := e.targetContainer(ctx, input)
	if err != nil {
		return err
	}
	if e.uplink != nil || (item.Config != nil && item.Config.Labels[uplinkEnabledLabel] == "true") {
		if err := e.retireUplink(ctx, input); err != nil {
			return err
		}
	}
	if item.ID != "" {
		drain := input.Docker.DrainSeconds
		if drain == 0 {
			drain = 3
		}
		if drain > 3600 {
			return policy()
		}
		if err := e.stopWithin(ctx, item.ID, int(drain)); err != nil {
			return err
		}
		_, err = e.engine.ContainerRemove(ctx, item.ID, client.ContainerRemoveOptions{})
		if err := removal(ctx, err); err != nil {
			return err
		}
	}
	return e.removeNetwork(ctx, input)
}

func (e *Executor) stop(ctx context.Context, id string) error {
	return e.stopWithin(ctx, id, 3)
}

func (e *Executor) stopWithin(ctx context.Context, id string, seconds int) error {
	_, err := e.engine.ContainerStop(ctx, id, client.ContainerStopOptions{Timeout: &seconds})
	if err := removal(ctx, err); err != nil {
		return err
	}
	item, err := e.inspectContainer(ctx, id)
	if err != nil {
		return err
	}
	if item.ID != "" && (item.State.Running || item.State.Restarting) {
		return unknown(ctx)
	}
	return nil
}
