package docker

import (
	"archive/tar"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/egress/uplink"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

const (
	uplinkResourceLabel  = "codename.example/uplink-resource"
	uplinkContainerLabel = "codename.example/uplink-container"
	uplinkEnabledLabel   = "codename.example/uplink-enabled"
	uplinkDirectory      = "/runtime-uplink"
	uplinkBinaryName     = "codename-runtime-uplink"
	uplinkBinary         = uplinkDirectory + "/" + uplinkBinaryName
)

type UplinkOptions struct {
	Address    netip.Addr
	Peers      []netip.Addr
	Image      string
	Executable string
}

func (options UplinkOptions) validated() (UplinkOptions, error) {
	repository, digest, hasDigest := strings.Cut(options.Image, "@sha256:")
	decoded, digestErr := hex.DecodeString(digest)
	if !options.Address.Is4() || !validate.PrivateBackendIP(options.Address) || len(options.Peers) == 0 ||
		len(options.Peers) > 128 || !hasDigest || !validate.OCIRepository(repository) || digestErr != nil ||
		len(decoded) != 32 || !filepath.IsAbs(options.Executable) {
		return UplinkOptions{}, policy()
	}
	options.Peers = slices.Clone(options.Peers)
	for i, peer := range options.Peers {
		if !peer.Is4() || !validate.PrivateBackendIP(peer) || slices.Contains(options.Peers[:i], peer) {
			return UplinkOptions{}, policy()
		}
	}
	slices.SortFunc(options.Peers, netip.Addr.Compare)
	return options, nil
}

func (e *Executor) ensureUplink(ctx context.Context, input runtime.ResolvedPlacement, workload container.InspectResponse, netID string) error {
	endpoint, err := workloadEndpoint(ctx, workload, netID, input.Docker.Port)
	if err != nil {
		return err
	}
	name := containerName(input) + "-uplink"
	labels := uplinkLabels(workload.Config.Labels)
	labels[uplinkContainerLabel] = workload.ID
	relay, err := e.findUplink(ctx, name, labels)
	if err != nil {
		return err
	}
	args := []string{"runtime-uplink", endpoint.String()}
	for _, peer := range e.uplink.Peers {
		args = append(args, peer.String())
	}
	image, err := e.resolveImage(ctx, e.uplink.Image)
	if err != nil {
		return err
	}
	if relay.ID == "" {
		relay, err = e.createUplink(ctx, name, netID, image, args, labels)
		if err != nil {
			return err
		}
	}
	if relay.Image != image || !validUplinkConfig(relay, netID, args) {
		return conflict()
	}
	if relay.State.Status != container.StateRunning {
		if err := e.copyUplinkBinary(ctx, relay.ID); err != nil {
			return err
		}
		if _, err := e.engine.ContainerStart(ctx, relay.ID, client.ContainerStartOptions{}); err != nil {
			return errcode.New(errcode.WORK002, fmt.Errorf("start workload uplink: %w", err))
		}
		relay, err = e.inspectContainer(ctx, relay.ID)
		if err != nil {
			return err
		}
	}
	if !publishedUplink(relay, e.uplink.Address).IsValid() {
		return errcode.New(errcode.WORK002, errors.New("workload uplink has no approved published endpoint"))
	}
	return nil
}

func (e *Executor) createUplink(ctx context.Context, name, netID, image string, args []string, labels map[string]string) (container.InspectResponse, error) {
	port, _ := network.PortFrom(uplink.Port, network.TCP)
	result, err := e.engine.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: name, Image: image,
		Config: &container.Config{
			User: strconv.Itoa(runtime.WorkloadUID) + ":" + strconv.Itoa(runtime.WorkloadGID), Labels: labels,
			Entrypoint: []string{uplinkBinary}, Cmd: args, ExposedPorts: network.PortSet{port: {}},
		},
		HostConfig: &container.HostConfig{
			NetworkMode: "bridge", ReadonlyRootfs: true, RestartPolicy: container.RestartPolicy{Name: container.RestartPolicyUnlessStopped}, CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges=true"},
			PortBindings: network.PortMap{port: []network.PortBinding{{HostIP: e.uplink.Address}}},
			Mounts: []mount.Mount{{Type: mount.TypeVolume, Target: uplinkDirectory,
				VolumeOptions: &mount.VolumeOptions{NoCopy: true}}},
		},
		NetworkingConfig: &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{
			"bridge": {}, netID: {NetworkID: netID},
		}},
	})
	if err != nil {
		return container.InspectResponse{}, errcode.New(errcode.WORK002, fmt.Errorf("create workload uplink: %w", err))
	}
	if result.ID == "" {
		return container.InspectResponse{}, unknown(ctx)
	}
	return e.inspectContainer(ctx, result.ID)
}

func (e *Executor) copyUplinkBinary(ctx context.Context, relay string) error {
	err := e.copyRuntimeBinary(ctx, relay, e.uplink.Executable, uplinkDirectory, uplinkBinaryName)
	if err != nil && errcode.Of(err) != errcode.RUN002 {
		return errcode.New(errcode.WORK002, fmt.Errorf("copy workload uplink executable: %w", err))
	}
	return err
}

func (e *Executor) copyRuntimeBinary(ctx context.Context, id, executable, directory, filename string) error {
	root, err := os.OpenRoot(filepath.Dir(executable))
	if err != nil {
		return policy()
	}
	defer func() { _ = root.Close() }()
	file, info, err := validate.OpenRegular(root, filepath.Base(executable))
	if err != nil {
		return policy()
	}
	defer func() { _ = file.Close() }()
	if info.Size() <= 0 || info.Size() > 128<<20 {
		return policy()
	}
	reader, writer := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		archive := tar.NewWriter(writer)
		err := archive.WriteHeader(&tar.Header{Name: filename, Size: info.Size(), Mode: 0o555})
		if err == nil {
			_, err = io.Copy(archive, file)
		}
		if err == nil {
			err = archive.Close()
		}
		_ = writer.CloseWithError(err)
	}()
	_, err = e.engine.CopyToContainer(ctx, id, client.CopyToContainerOptions{
		DestinationPath: directory, Content: reader, CopyUIDGID: true,
	})
	_ = reader.Close()
	<-done
	if err != nil {
		return err
	}
	return nil
}

func (e *Executor) retireUplink(ctx context.Context, input runtime.ResolvedPlacement, grace time.Duration) error {
	labels := resourceLabels(input)
	labels[revisionLabel] = input.RevisionID.String()
	relay, err := e.findUplink(ctx, containerName(input)+"-uplink", uplinkLabels(labels))
	if err != nil || relay.ID == "" {
		return err
	}
	if err := e.stopWithTimeout(ctx, relay.ID, grace); err != nil {
		return err
	}
	_, err = e.engine.ContainerRemove(ctx, relay.ID, client.ContainerRemoveOptions{RemoveVolumes: true})
	return removal(ctx, err)
}

func (e *Executor) findUplink(ctx context.Context, name string, labels map[string]string) (container.InspectResponse, error) {
	list, err := e.engine.ContainerList(ctx, client.ContainerListOptions{
		All: true, Filters: client.Filters{}.Add("name", "^/?"+name+"$"),
	})
	if err != nil {
		return container.InspectResponse{}, unknown(ctx)
	}
	for _, summary := range list.Items {
		if !slices.Contains(summary.Names, "/"+name) {
			continue
		}
		item, err := e.inspectContainer(ctx, summary.ID)
		if err != nil {
			return container.InspectResponse{}, err
		}
		if item.Name != "/"+name || !labelsMatch(item.Config.Labels, labels) {
			return container.InspectResponse{}, conflict()
		}
		return item, nil
	}
	return container.InspectResponse{}, nil
}

func (e *Executor) observeUplink(ctx context.Context, item container.InspectResponse, replica runtime.DockerReplica) (netip.AddrPort, bool, error) {
	if e.uplink == nil || item.State.Status != container.StateRunning {
		return netip.AddrPort{}, false, nil
	}
	relay, err := e.relayFor(ctx, item)
	if err != nil {
		return netip.AddrPort{}, false, err
	}
	published := publishedUplink(relay, e.uplink.Address)
	return published, published.IsValid() && e.verifyServingInstance(ctx, item, relay, replica), nil
}

func (e *Executor) verifyServingInstance(ctx context.Context, item, relay container.InspectResponse, replica runtime.DockerReplica) bool {
	if replica.PlacementID == (work.ID{}) || replica.Slot == 0 || item.NetworkSettings == nil || len(item.NetworkSettings.Networks) != 1 {
		return false
	}
	labels := item.Config.Labels
	org, orgErr := work.ParseID(labels[orgLabel])
	app, appErr := work.ParseID(labels[appLabel])
	env, envErr := work.ParseID(labels[envLabel])
	if orgErr != nil || appErr != nil || envErr != nil {
		return false
	}
	input := runtime.ResolvedPlacement{ApplicationID: app, Target: e.target, Docker: &runtime.DockerPlacement{
		InstallationID: e.installation, OrganizationID: org, EnvironmentID: env,
	}}
	network, err := e.inspectNetwork(ctx, input)
	if err != nil || network.ID == "" {
		return false
	}
	destination, err := workloadEndpoint(ctx, item, network.ID, replica.Port)
	if err != nil {
		return false
	}
	args := []string{"runtime-uplink", destination.String()}
	for _, peer := range e.uplink.Peers {
		args = append(args, peer.String())
	}
	if !validUplinkConfig(relay, network.ID, args) {
		return false
	}
	image, err := e.engine.ImageInspect(ctx, item.Image)
	if err != nil || image.ID != item.Image {
		return false
	}
	return slices.ContainsFunc(image.RepoDigests, func(ref string) bool {
		_, digest, found := strings.Cut(ref, "@sha256:")
		return found && digest == replica.ImageDigest.String()
	})
}

func (e *Executor) relayFor(ctx context.Context, item container.InspectResponse) (container.InspectResponse, error) {
	labels := uplinkLabels(item.Config.Labels)
	labels[uplinkContainerLabel] = item.ID
	return e.findUplink(ctx, strings.TrimPrefix(item.Name, "/")+"-uplink", labels)
}

func (e *Executor) probeThroughUplink(ctx context.Context, item container.InspectResponse, replica runtime.DockerReplica, health runtime.BackendHealth) bool {
	timeout := health.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	relay, err := e.relayFor(ctx, item)
	if err != nil || !publishedUplink(relay, e.uplink.Address).IsValid() {
		return false
	}
	address, err := netip.ParseAddr(replica.Address)
	if err != nil {
		return false
	}
	port := replica.Port
	if health.Port != 0 {
		port = health.Port
	}
	exec, err := e.engine.ExecCreate(ctx, relay.ID, client.ExecCreateOptions{
		Cmd: uplinkProbeCommand(netip.AddrPortFrom(address, port), health), AttachStdout: true, AttachStderr: true,
	})
	if err != nil {
		return false
	}
	stream, err := e.engine.ExecAttach(ctx, exec.ID, client.ExecAttachOptions{})
	if err != nil {
		return false
	}
	defer stream.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := stream.Conn.SetDeadline(deadline); err != nil {
			return false
		}
	}
	if _, err := io.Copy(io.Discard, io.LimitReader(stream.Reader, 4096)); err != nil {
		return false
	}
	result, err := e.engine.ExecInspect(ctx, exec.ID, client.ExecInspectOptions{})
	return err == nil && !result.Running && result.ExitCode == 0
}

func uplinkProbeCommand(endpoint netip.AddrPort, health runtime.BackendHealth) []string {
	path, minimum, maximum := health.Path, health.SuccessMin, health.SuccessMax
	if health.Kind == runtime.ProbeTCP {
		path = ""
	} else if path == "" {
		path = "/"
	}
	if minimum == 0 {
		minimum, maximum = 200, 499
	}
	return []string{uplinkBinary, "runtime-probe", endpoint.String(), path, strconv.Itoa(int(minimum)), strconv.Itoa(int(maximum))}
}

func uplinkLabels(labels map[string]string) map[string]string {
	return map[string]string{
		ownerLabel: labels[ownerLabel], orgLabel: labels[orgLabel], targetLabel: labels[targetLabel],
		appLabel: labels[appLabel], envLabel: labels[envLabel], revisionLabel: labels[revisionLabel],
		uplinkResourceLabel: labels[resourceLabel],
	}
}

func workloadEndpoint(ctx context.Context, item container.InspectResponse, netID string, port uint16) (netip.AddrPort, error) {
	if item.NetworkSettings != nil {
		for _, endpoint := range item.NetworkSettings.Networks {
			if endpoint != nil && endpoint.NetworkID == netID && validate.PrivateBackendIP(endpoint.IPAddress) {
				return netip.AddrPortFrom(endpoint.IPAddress, port), nil
			}
		}
	}
	return netip.AddrPort{}, unknown(ctx)
}

func validUplinkConfig(relay container.InspectResponse, netID string, args []string) bool {
	if relay.NetworkSettings == nil || len(relay.NetworkSettings.Networks) != 2 || relay.NetworkSettings.Networks["bridge"] == nil ||
		relay.HostConfig == nil || relay.HostConfig.Privileged || !relay.HostConfig.ReadonlyRootfs ||
		!slices.Contains(relay.HostConfig.CapDrop, "ALL") || !slices.Equal(relay.Config.Entrypoint, []string{uplinkBinary}) ||
		!slices.Equal(relay.Config.Cmd, args) || len(relay.Mounts) != 1 || relay.Mounts[0].Type != mount.TypeVolume ||
		relay.Mounts[0].Destination != uplinkDirectory {
		return false
	}
	for _, endpoint := range relay.NetworkSettings.Networks {
		if endpoint != nil && endpoint.NetworkID == netID {
			return true
		}
	}
	return false
}

func publishedUplink(relay container.InspectResponse, address netip.Addr) netip.AddrPort {
	if relay.State == nil || relay.State.Status != container.StateRunning || relay.NetworkSettings == nil {
		return netip.AddrPort{}
	}
	port, _ := network.PortFrom(uplink.Port, network.TCP)
	bindings := relay.NetworkSettings.Ports[port]
	if len(bindings) != 1 || bindings[0].HostIP != address {
		return netip.AddrPort{}
	}
	number, err := strconv.ParseUint(bindings[0].HostPort, 10, 16)
	if err != nil || number == 0 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(address, uint16(number))
}
