//go:build linux

package docker

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

// The index and its Linux AMD64 manifest are pinned in tools/versions.lock.
const cloudflaredImage = work.TunnelConnectorImage

const (
	connectorVersionLabel = "codename.example/connector-version"
	connectorGroupLabel   = "codename.example/connector-group"
	connectorMountPath    = "/run/codename-tunnel-token"
	connectorUser         = "65532:65532"
	linuxTmpfsMagic       = 0x01021994
)

type Cloudflared struct {
	engine    *client.Client
	network   string
	directory string
	readiness func(context.Context, netip.AddrPort) (string, error)
}

type CloudflaredConfig struct {
	Socket, Network, TokenDirectory string
}

type CloudflaredScope struct {
	Installation, Organization, Server, Group, Tunnel work.ID
}

type RunningConnector struct {
	ID      string
	Current bool
}

func OpenCloudflared(config CloudflaredConfig, readiness func(context.Context, netip.AddrPort) (string, error)) (*Cloudflared, error) {
	if !filepath.IsAbs(config.Socket) || !filepath.IsAbs(config.TokenDirectory) ||
		filepath.Clean(config.TokenDirectory) != config.TokenDirectory ||
		filepath.Clean(config.Socket) != config.Socket || config.Network == "" {
		return nil, errcode.REQ006
	}
	socket, err := os.Lstat(config.Socket)
	if err != nil || socket.Mode()&os.ModeSocket == 0 {
		return nil, errcode.REQ006
	}
	if err := ensureConnectorDirectory(config.TokenDirectory); err != nil {
		return nil, err
	}
	engine, err := client.New(client.WithHost("unix://" + config.Socket))
	if err != nil {
		return nil, errcode.REQ006
	}
	return &Cloudflared{engine: engine, network: config.Network, directory: config.TokenDirectory, readiness: readiness}, nil
}

func ensureConnectorDirectory(path string) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if !isConnectorTmpfs(filepath.Dir(path)) {
			return errcode.REQ006
		}
		if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return errcode.REQ006
		}
	}
	return checkConnectorDirectory(path)
}

func isConnectorTmpfs(path string) bool {
	var fs syscall.Statfs_t
	return syscall.Statfs(path, &fs) == nil && fs.Type == linuxTmpfsMagic
}

func checkConnectorDirectory(path string) error {
	var stat syscall.Stat_t
	if !isConnectorTmpfs(path) ||
		syscall.Lstat(path, &stat) != nil || stat.Mode&(syscall.S_IFMT|0o777) != syscall.S_IFDIR|0o700 ||
		int64(stat.Uid) != int64(os.Geteuid()) {
		return errcode.REQ006
	}
	return nil
}

func (c *Cloudflared) Close() error { return c.engine.Close() }

func (c *Cloudflared) Check(ctx context.Context) error {
	info, err := c.engine.Info(ctx, client.InfoOptions{})
	if err != nil || !slices.Contains(info.Info.SecurityOptions, "name=rootless") {
		return errcode.TUN001
	}
	_, err = c.networkID(ctx)
	return err
}

func (c *Cloudflared) networkID(ctx context.Context) (string, error) {
	result, err := c.engine.NetworkInspect(ctx, c.network, client.NetworkInspectOptions{})
	net := result.Network
	if err != nil || net.ID == "" || net.Driver != "bridge" || net.Scope != "local" || net.Ingress || net.Internal {
		return "", errcode.TUN001
	}
	return net.ID, nil
}

func (c *Cloudflared) Ensure(ctx context.Context, scope CloudflaredScope, version work.ID, token secretvalue.Value) ([]RunningConnector, error) {
	if err := c.Start(ctx, scope, version, token); err != nil {
		return nil, err
	}
	return c.ObserveConnectors(ctx, scope, version)
}

func (c *Cloudflared) Start(ctx context.Context, scope CloudflaredScope, version work.ID, token secretvalue.Value) error {
	netID, err := c.networkID(ctx)
	if err != nil {
		return err
	}
	labels := cloudflaredLabels(scope)
	labels[connectorVersionLabel] = version.String()
	item, err := c.ensureContainer(ctx, labels, scope.Tunnel, version, netID, token)
	if err != nil {
		return err
	}
	if !item.State.Running {
		if _, err := c.engine.ContainerStart(ctx, item.ID, client.ContainerStartOptions{}); err != nil {
			return errcode.TUN001
		}
	}
	return nil
}

func cloudflaredLabels(scope CloudflaredScope) map[string]string {
	return map[string]string{ownerLabel: scope.Installation.String(), orgLabel: scope.Organization.String(),
		targetLabel: scope.Server.String(), resourceLabel: scope.Tunnel.String(), connectorGroupLabel: scope.Group.String()}
}

func (c *Cloudflared) ensureContainer(ctx context.Context, labels map[string]string, tunnel, version work.ID, netID string,
	token secretvalue.Value) (container.InspectResponse, error) {
	name := "cn-cloudflared-" + version.String()
	image, err := c.engine.ImageInspect(ctx, cloudflaredImage)
	if err != nil || image.ID == "" || image.Config == nil || len(image.Config.Volumes) != 0 ||
		!matchesImageDigest(image.RepoDigests, cloudflaredImage) {
		return container.InspectResponse{}, errcode.TUN001
	}
	if err := c.writeToken(tunnel, version, token); err != nil {
		return container.InspectResponse{}, err
	}
	inspect, err := c.engine.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	if errdefs.IsNotFound(err) {
		return c.createConnector(ctx, name, labels, image.ID, netID, tunnel, version)
	}
	if err != nil || !matchesCloudflared(inspect.Container, labels, image.ID, netID, c.tokenFile(tunnel, version)) {
		return container.InspectResponse{}, errcode.TUN001
	}
	return inspect.Container, nil
}

func (c *Cloudflared) createConnector(ctx context.Context, name string, labels map[string]string, image, netID string, tunnel, version work.ID) (container.InspectResponse, error) {
	port := cloudflaredPort()
	host := &container.HostConfig{ReadonlyRootfs: true, NetworkMode: container.NetworkMode(netID),
		CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges=true"},
		Mounts:        []mount.Mount{{Type: mount.TypeBind, Source: c.tokenFile(tunnel, version), Target: connectorMountPath, ReadOnly: true}},
		PortBindings:  network.PortMap{port: {{HostIP: loopbackIP()}}},
		LogConfig:     container.LogConfig{Type: "none"},
		RestartPolicy: container.RestartPolicy{Name: container.RestartPolicyUnlessStopped}}
	created, err := c.engine.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: name, Image: image, Config: &container.Config{User: connectorUser, Labels: labels,
			Entrypoint: []string{"/usr/local/bin/cloudflared"},
			Cmd:        connectorCommand(), ExposedPorts: network.PortSet{port: {}}},
		HostConfig: host,
		NetworkingConfig: &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{
			netID: {NetworkID: netID}}}})
	if err != nil || created.ID == "" {
		return container.InspectResponse{}, errcode.TUN001
	}
	inspect, err := c.engine.ContainerInspect(ctx, created.ID, client.ContainerInspectOptions{})
	if err != nil || !matchesCloudflared(inspect.Container, labels, image, netID, c.tokenFile(tunnel, version)) {
		return container.InspectResponse{}, errcode.TUN001
	}
	return inspect.Container, nil
}

func connectorCommand() []string {
	return []string{"tunnel", "--no-autoupdate", "--metrics", "0.0.0.0:2000", "run", "--token-file", connectorMountPath}
}

func matchesCloudflared(item container.InspectResponse, labels map[string]string, image, netID, file string) bool {
	cfg, host := item.Config, item.HostConfig
	if item.ID == "" || item.Image != image || item.State == nil || cfg == nil || host == nil ||
		!labelsMatch(cfg.Labels, labels) || cfg.User != connectorUser || !slices.Equal(cfg.Cmd, connectorCommand()) ||
		!slices.Equal(cfg.Entrypoint, []string{"/usr/local/bin/cloudflared"}) || !host.ReadonlyRootfs || host.Privileged ||
		string(host.NetworkMode) != netID || host.LogConfig.Type != "none" || len(host.Mounts) != 1 || len(host.Binds) != 0 ||
		!slices.Contains(host.CapDrop, "ALL") || len(host.CapAdd) != 0 || !slices.Contains(host.SecurityOpt, "no-new-privileges=true") {
		return false
	}
	attached := host.Mounts[0]
	return attached.Type == mount.TypeBind && attached.Source == file && attached.Target == connectorMountPath && attached.ReadOnly
}

func (c *Cloudflared) tokenFile(tunnel, version work.ID) string {
	return filepath.Join(c.directory, tunnel.String()+"-"+version.String()+".token")
}

func (c *Cloudflared) writeToken(tunnel, version work.ID, token secretvalue.Value) error {
	return token.Reveal(func(raw []byte) error {
		if len(raw) == 0 || len(raw) > 4096 {
			return errcode.SECRET001
		}
		path := c.tokenFile(tunnel, version)
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return compareConnectorToken(path, raw)
		}
		return writeConnectorToken(path, raw)
	})
}

func writeConnectorToken(path string, raw []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".connector-")
	if err != nil {
		return errcode.SECRET001
	}
	defer func() { _ = os.Remove(file.Name()) }()
	_, writeErr := file.Write(raw)
	if errors.Join(writeErr, file.Chmod(0o444), file.Close()) != nil {
		return errcode.SECRET001
	}
	err = os.Link(file.Name(), path)
	if errors.Is(err, os.ErrExist) {
		return compareConnectorToken(path, raw)
	}
	if err != nil {
		return errcode.SECRET001
	}
	return nil
}

func compareConnectorToken(path string, raw []byte) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o444 || info.Size() != int64(len(raw)) {
		return errcode.SECRET001
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return errcode.SECRET001
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(filepath.Base(path))
	if err != nil {
		return errcode.SECRET001
	}
	defer func() { _ = file.Close() }()
	present, err := io.ReadAll(io.LimitReader(file, 4097))
	defer clear(present)
	if err != nil || subtle.ConstantTimeCompare(present, raw) != 1 {
		return errcode.SECRET001
	}
	return nil
}

func cloudflaredPort() network.Port {
	port, _ := network.PortFrom(2000, network.TCP)
	return port
}

func (c *Cloudflared) ObserveConnectors(ctx context.Context, scope CloudflaredScope, version work.ID) ([]RunningConnector, error) {
	all, err := c.scopedContainers(ctx, scope)
	if err != nil {
		return nil, err
	}
	connectors := make([]RunningConnector, 0, len(all))
	for _, item := range all {
		if item.State == nil || !item.State.Running {
			continue
		}
		current := item.Config.Labels[connectorVersionLabel] == version.String()
		id, err := c.connectorID(ctx, item)
		if !current && errors.Is(err, connectorStarting{}) {
			continue
		}
		if err != nil {
			return nil, err
		}
		connectors = append(connectors, RunningConnector{ID: id, Current: current})
	}
	if !slices.ContainsFunc(connectors, func(item RunningConnector) bool { return item.Current }) {
		return nil, connectorStarting{}
	}
	return connectors, nil
}

func (c *Cloudflared) scopedContainers(ctx context.Context, scope CloudflaredScope) ([]container.InspectResponse, error) {
	labels := cloudflaredLabels(scope)
	rows, err := c.engine.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: labelFilters(labels)})
	if err != nil || len(rows.Items) > 26 {
		return nil, errcode.TUN001
	}
	containers := make([]container.InspectResponse, 0, len(rows.Items))
	for _, summary := range rows.Items {
		response, err := c.engine.ContainerInspect(ctx, summary.ID, client.ContainerInspectOptions{})
		item := response.Container
		if err != nil || item.Config == nil || !labelsMatch(item.Config.Labels, labels) {
			return nil, errcode.TUN001
		}
		version, err := work.ParseID(item.Config.Labels[connectorVersionLabel])
		if err != nil || item.Name != "/cn-cloudflared-"+version.String() {
			return nil, errcode.TUN001
		}
		containers = append(containers, item)
	}
	return containers, nil
}

func (c *Cloudflared) connectorID(ctx context.Context, item container.InspectResponse) (string, error) {
	if item.NetworkSettings == nil {
		return "", connectorStarting{}
	}
	ports := item.NetworkSettings.Ports[cloudflaredPort()]
	if len(ports) != 1 || ports[0].HostIP != loopbackIP() {
		return "", connectorStarting{}
	}
	port, err := strconv.ParseUint(ports[0].HostPort, 10, 16)
	if err != nil || port == 0 {
		return "", connectorStarting{}
	}
	if c.readiness == nil {
		return "", errcode.TUN001
	}
	observed, err := c.readiness(ctx, netip.AddrPortFrom(ports[0].HostIP, uint16(port)))
	if err != nil {
		return "", connectorStarting{}
	}
	id, err := work.ParseID(observed)
	if err != nil || id == (work.ID{}) {
		return "", errcode.TUN001
	}
	return id.String(), nil
}

func (c *Cloudflared) Stop(ctx context.Context, scope CloudflaredScope, keep work.ID) error {
	all, err := c.scopedContainers(ctx, scope)
	if err != nil {
		return err
	}
	for _, item := range all {
		version, _ := work.ParseID(item.Config.Labels[connectorVersionLabel])
		if version != keep {
			if err := c.removeConnector(ctx, item); err != nil {
				return err
			}
		}
	}
	return c.removeUnusedTokens(scope.Tunnel, keep)
}

func (c *Cloudflared) removeUnusedTokens(tunnel, keep work.ID) error {
	paths, err := filepath.Glob(filepath.Join(c.directory, tunnel.String()+"-*.token"))
	if err != nil {
		return errcode.SECRET001
	}
	for _, path := range paths {
		if path != c.tokenFile(tunnel, keep) {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return errcode.SECRET001
			}
		}
	}
	return nil
}

func (c *Cloudflared) removeConnector(ctx context.Context, item container.InspectResponse) error {
	grace := 10
	if _, err := c.engine.ContainerStop(ctx, item.ID, client.ContainerStopOptions{Timeout: &grace}); err != nil && !errdefs.IsNotFound(err) {
		return errcode.TUN001
	}
	if _, err := c.engine.ContainerRemove(ctx, item.ID, client.ContainerRemoveOptions{}); err != nil && !errdefs.IsNotFound(err) {
		return errcode.TUN001
	}
	return nil
}

type connectorStarting struct{}

func (connectorStarting) Error() string             { return errcode.TUN001.Error() }
func (connectorStarting) Retryable() bool           { return true }
func (connectorStarting) RetryAfter() time.Duration { return 5 * time.Second }

func loopbackIP() netip.Addr { return netip.AddrFrom4([4]byte{127, 0, 0, 1}) }
