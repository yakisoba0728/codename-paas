package docker

import (
	"context"

	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/api/types/volume"
	"github.com/moby/moby/client"
)

const gatewayMode = "com.docker.network.bridge.gateway_mode_ipv4"

func (e *Executor) inspectNetwork(ctx context.Context, input runtime.ResolvedPlacement) (network.Inspect, error) {
	name := networkName(input)
	list, err := e.engine.NetworkList(ctx, client.NetworkListOptions{Filters: client.Filters{}.Add("name", "^"+name+"$")})
	if err != nil {
		return network.Inspect{}, unknown(ctx)
	}
	var found network.Inspect
	for _, summary := range list.Items {
		if summary.Name != name {
			continue
		}
		if found.ID != "" {
			return network.Inspect{}, conflict()
		}
		result, err := e.engine.NetworkInspect(ctx, summary.ID, client.NetworkInspectOptions{})
		if err != nil {
			return network.Inspect{}, unknown(ctx)
		}
		found = result.Network
		if !validNetwork(found, input) {
			return network.Inspect{}, conflict()
		}
	}
	return found, nil
}

func validNetwork(item network.Inspect, input runtime.ResolvedPlacement) bool {
	return item.ID != "" && item.Name == networkName(input) && labelsMatch(item.Labels, scope(input)) &&
		item.Driver == "bridge" && item.Scope == "local" && item.Internal && !item.EnableIPv6 &&
		item.Options[gatewayMode] == "isolated"
}

func (e *Executor) ensureNetwork(ctx context.Context, input runtime.ResolvedPlacement, networkID string) (string, error) {
	if networkID != "" {
		return networkID, nil
	}
	created, err := e.engine.NetworkCreate(ctx, networkName(input), client.NetworkCreateOptions{
		Driver: "bridge", Scope: "local", Internal: true, EnableIPv6: new(false),
		Options: map[string]string{gatewayMode: "isolated"}, Labels: scope(input),
	})
	if err != nil {
		return "", unknown(ctx)
	}
	item, err := e.inspectNetwork(ctx, input)
	if err != nil {
		return "", err
	}
	if item.ID == "" || item.ID != created.ID {
		return "", unknown(ctx)
	}
	return item.ID, nil
}

func (e *Executor) removeNetwork(ctx context.Context, input runtime.ResolvedPlacement) error {
	item, err := e.inspectNetwork(ctx, input)
	if err != nil || item.ID == "" {
		return err
	}
	list, err := e.engine.ContainerList(ctx, client.ContainerListOptions{
		All: true, Filters: client.Filters{}.Add("network", item.ID),
	})
	if err != nil {
		return unknown(ctx)
	}
	if len(list.Items) != 0 || len(item.Containers) != 0 {
		return conflict()
	}
	_, err = e.engine.NetworkRemove(ctx, item.ID, client.NetworkRemoveOptions{})
	return removal(ctx, err)
}

func (e *Executor) inspectVolume(ctx context.Context, input runtime.ResolvedPlacement, name string, spec runtime.DockerVolume) (bool, error) {
	list, err := e.engine.VolumeList(ctx, client.VolumeListOptions{Filters: client.Filters{}.Add("name", "^"+name+"$")})
	if err != nil || len(list.Warnings) != 0 {
		return false, unknown(ctx)
	}
	for _, item := range list.Items {
		if item.Name != name {
			continue
		}
		if !validVolume(item, input, name, spec) {
			return false, conflict()
		}
		return true, nil
	}
	return false, nil
}

func validVolume(item volume.Volume, input runtime.ResolvedPlacement, name string, spec runtime.DockerVolume) bool {
	return item.Name == name && item.Driver == "local" && item.Scope == "local" && len(item.Options) == 0 &&
		labelsMatch(item.Labels, volumeLabels(input, spec.ClaimID))
}

func (e *Executor) ensureVolume(ctx context.Context, input runtime.ResolvedPlacement, spec runtime.DockerVolume) error {
	name := volumeName(spec.ClaimID)
	result, err := e.engine.VolumeCreate(ctx, client.VolumeCreateOptions{
		Name: name, Driver: "local", Labels: volumeLabels(input, spec.ClaimID),
	})
	if err != nil {
		return unknown(ctx)
	}
	if !validVolume(result.Volume, input, name, spec) {
		return conflict()
	}
	return nil
}

func (e *Executor) removeVolume(ctx context.Context, input runtime.ResolvedPlacement, spec runtime.DockerVolume) error {
	name := volumeName(spec.ClaimID)
	exists, err := e.inspectVolume(ctx, input, name, spec)
	if err != nil || !exists {
		return err
	}
	list, err := e.engine.ContainerList(ctx, client.ContainerListOptions{
		All: true, Filters: client.Filters{}.Add("volume", name),
	})
	if err != nil {
		return unknown(ctx)
	}
	if len(list.Items) != 0 {
		return conflict()
	}
	_, err = e.engine.VolumeRemove(ctx, name, client.VolumeRemoveOptions{})
	return removal(ctx, err)
}

func removal(ctx context.Context, err error) error {
	if err != nil {
		return unknown(ctx)
	}
	return nil
}
