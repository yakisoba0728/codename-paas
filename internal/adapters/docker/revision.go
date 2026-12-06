package docker

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

func (e *Executor) ensureRevision(ctx context.Context, input runtime.ResolvedPlacement, applied runtime.AppliedResource,
	credential secretvalue.Value, values []runtime.DockerSecretValue) error {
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
	replacing := input.RestartOrdinal != 0 && applied.RevisionID == input.RevisionID &&
		applied.RestartOrdinal != input.RestartOrdinal
	if input.RestartOrdinal != 0 && applied.RevisionID != input.RevisionID {
		return conflict()
	}
	if replacing && input.Docker.StopBeforeStart() {
		writers, err = e.restartWriters(ctx, input, applied.RestartOrdinal, writers)
		if err != nil {
			return err
		}
	}
	imageID, err := e.resolveImageWithCredential(ctx, imageReference(input), input.Docker.Pull.Version != (runtime.ID{}), credential)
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
	return e.cutover(ctx, input, current, netID, imageID, writers, replacing, values)
}

func (e *Executor) restartWriters(ctx context.Context, input runtime.ResolvedPlacement, ordinal uint64, writers []string) ([]string, error) {
	input.RestartOrdinal = ordinal
	prior, err := e.targetContainer(ctx, input)
	if err != nil {
		return nil, err
	}
	if prior.ID == "" || (len(writers) > 0 && writers[0] != prior.ID) {
		return nil, conflict()
	}
	return []string{prior.ID}, nil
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
	ordinal, validOrdinal := instanceOrdinal(item.Config.Labels)
	if !validOrdinal || ordinal != input.RestartOrdinal || !labelsMatch(item.Config.Labels, resourceLabels(input)) ||
		item.Config.Labels[revisionLabel] != input.RevisionID.String() ||
		item.Name != "/"+containerName(input) {
		return container.InspectResponse{}, conflict()
	}
	return item, nil
}

func (e *Executor) cutover(ctx context.Context, input runtime.ResolvedPlacement, current container.InspectResponse,
	netID, imageID string, writers []string, replacing bool, values []runtime.DockerSecretValue) error {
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
	err := e.startRevision(ctx, input, current, netID, imageID, values)
	if err == nil {
		return nil
	}
	if replacing {
		if cleanup := e.restoreRevision(ctx, input, current.ID, writers, true); cleanup != nil {
			return cleanup
		}
		return errcode.RUN002
	}
	if len(writers) == 1 {
		_ = e.restoreRevision(ctx, input, current.ID, writers, false)
	}
	return err
}

func (e *Executor) startRevision(ctx context.Context, input runtime.ResolvedPlacement, current container.InspectResponse,
	netID, imageID string, values []runtime.DockerSecretValue) error {
	if current.State.Status != container.StateRunning {
		if err := e.startWorkload(ctx, current.ID, values); err != nil {
			return err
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
		if err := e.ensureUplink(ctx, input, observed, netID); err != nil {
			return err
		}
	}
	if input.RestartOrdinal != 0 {
		return e.waitReady(ctx, input, current.ID, netID, imageID)
	}
	return nil
}

func (e *Executor) waitReady(ctx context.Context, input runtime.ResolvedPlacement, id, netID, imageID string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	interval := input.Docker.Readiness.Interval
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		item, err := e.inspectOwnedContainer(ctx, input, id)
		if err != nil {
			return err
		}
		if !item.State.Running || !matchesContainer(item, input, netID, imageID) {
			return errcode.RUN002
		}
		replica, err := observedReplica(input.Resource.ID, item)
		if err != nil {
			return err
		}
		if e.probeRevision(ctx, item, replica, input.Docker.Readiness) {
			return nil
		}
		select {
		case <-ctx.Done():
			return errcode.RUN002
		case <-ticker.C:
		}
	}
}

func (e *Executor) probeRevision(ctx context.Context, item container.InspectResponse, replica runtime.DockerReplica, health runtime.BackendHealth) bool {
	if e.readiness != nil {
		return e.ready(ctx, replica)
	}
	if e.uplink == nil {
		return item.State.Health != nil && item.State.Health.Status == container.Healthy
	}
	return e.probeThroughUplink(ctx, item, replica, health)
}

func (e *Executor) restoreRevision(ctx context.Context, input runtime.ResolvedPlacement, candidate string, writers []string, verify bool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	defer cancel()
	if e.uplink != nil {
		_ = e.retireUplink(ctx, input, 0)
	}
	if err := e.stop(ctx, candidate); err != nil {
		return err
	}
	// Removing the candidate also fences a delayed Start by its old container ID.
	if _, err := e.engine.ContainerRemove(ctx, candidate, client.ContainerRemoveOptions{}); err != nil {
		return unknown(ctx)
	}
	if len(input.Docker.Secrets) != 0 {
		if err := e.removeSecretWrapper(ctx, input); err != nil {
			return err
		}
	}
	for _, prior := range writers {
		if _, err := e.engine.ContainerStart(ctx, prior, client.ContainerStartOptions{}); err != nil {
			return unknown(ctx)
		}
		if verify {
			item, err := e.inspectContainer(ctx, prior)
			if err != nil || !item.State.Running {
				return unknown(ctx)
			}
		}
	}
	return nil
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
	var portBindings network.PortMap
	if input.Docker.FixedPort != 0 {
		portBindings = network.PortMap{port: {{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: strconv.Itoa(int(input.Docker.FixedPort))}}}
	}
	options := client.ContainerCreateOptions{
		Name: containerName(input), Image: imageID,
		Config: &container.Config{
			User: strconv.Itoa(runtime.WorkloadUID) + ":" + strconv.Itoa(runtime.WorkloadGID), Labels: labels,
			ExposedPorts: network.PortSet{port: {}},
		},
		HostConfig: &container.HostConfig{
			NetworkMode: container.NetworkMode(netID), ReadonlyRootfs: true, CapDrop: []string{"ALL"},
			SecurityOpt: []string{"no-new-privileges=true"}, Mounts: mounts, PortBindings: portBindings,
			RestartPolicy: container.RestartPolicy{Name: container.RestartPolicyDisabled},
		},
		NetworkingConfig: &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{
			netID: {NetworkID: netID},
		}},
	}
	if err := e.configureSecretWorkload(ctx, input, &options); err != nil {
		return container.InspectResponse{}, err
	}
	result, err := e.engine.ContainerCreate(ctx, options)
	if err != nil || result.ID == "" {
		return container.InspectResponse{}, unknown(ctx)
	}
	return e.inspectContainer(ctx, result.ID)
}

func matchesContainer(item container.InspectResponse, input runtime.ResolvedPlacement, netID, imageID string) bool {
	if netID == "" || item.Config.Labels[specLabel] != specDigest(input) || item.Image != imageID || !matchesSecretBindings(item, input) ||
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
	grace := input.Docker.DrainTimeout
	if e.uplink != nil || (item.Config != nil && item.Config.Labels[uplinkEnabledLabel] == "true") {
		if err := e.retireUplink(ctx, input, grace); err != nil {
			return err
		}
		grace = 0
	}
	if item.ID != "" {
		if err := e.stopWithTimeout(ctx, item.ID, grace); err != nil {
			return err
		}
		_, err = e.engine.ContainerRemove(ctx, item.ID, client.ContainerRemoveOptions{})
		if err := removal(ctx, err); err != nil {
			return err
		}
		if item.Config.Labels[secretWrapperLabel] == "true" {
			if err := e.removeSecretWrapper(ctx, input); err != nil {
				return err
			}
		}
	}
	return e.removeNetwork(ctx, input)
}

func (e *Executor) stop(ctx context.Context, id string) error {
	return e.stopWithTimeout(ctx, id, 0)
}

func (e *Executor) stopWithTimeout(ctx context.Context, id string, timeout time.Duration) error {
	seconds := 3
	if timeout > 0 {
		seconds = int(timeout / time.Second)
	}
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
