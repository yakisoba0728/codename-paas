//go:build linux && integration

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
	"golang.org/x/crypto/bcrypt"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/testkit"
)

const (
	r6RegistryUser = "fixture"
	r6RegistryPort = "5000"
	r6RegistryRepo = "r6/application"
)

type r6Lab struct {
	*labNetwork
	githubIP         netip.Addr
	appKeyFile       string
	peerBinary       string
	registryPassword string
	builderDir       string
	builderSocket    string
	builderContainer string
}

func startR6Lab(ctx context.Context, lab *labNetwork) *r6Lab {
	lab.t.Helper()
	r := startR6Peers(ctx, lab)
	r.startBuilder(ctx, false)
	return r
}

func startR6Peers(ctx context.Context, lab *labNetwork) *r6Lab {
	lab.t.Helper()
	return startR6PeersWithPull(ctx, lab, false)
}

func startR6PeersWithPull(ctx context.Context, lab *labNetwork, publicPull bool) *r6Lab {
	lab.t.Helper()
	r := &r6Lab{labNetwork: lab, githubIP: lab.subnet.Addr().Next().Next().Next().Next().Next()}
	lab.addresses[r6GitHubHost], lab.addresses["registry"] = r.githubIP, r.githubIP.Next()
	r.startGitHub(ctx)
	r.startRegistry(ctx, publicPull)
	return r
}

func (r *r6Lab) registryOrigin() string {
	return "https://" + net.JoinHostPort(r.host("registry"), r6RegistryPort)
}

func (r *r6Lab) startGitHub(ctx context.Context) {
	r.t.Helper()
	dir := r.peerDirectory("github", r6GitHubHost)
	r.stageRuntimeFiles(ctx, dir)
	appKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require(r.t, err)
	r.appKeyFile = filepath.Join(r.dir, "github-app-key.pem")
	require(r.t, os.WriteFile(r.appKeyFile, pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(appKey)), 0o600))
	require(r.t, os.WriteFile(filepath.Join(dir, "app-public.pem"),
		pemBlock("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&appKey.PublicKey)), 0o644))
	r.peerBinary = filepath.Join(dir, "github-peer")
	if _, err := execargv.RunProductFixtureGo(ctx, "test", "-c", "-tags=integration", "-o", r.peerBinary, "."); err != nil {
		r.t.Fatalf("build lab GitHub peer: %v", err)
	}
	r.startContainer(ctx, "github", r.githubIP, &container.Config{
		Image: testkit.OCIImage, Entrypoint: []string{"/peer/github-peer"}, Cmd: []string{"-test.run=^TestR6GitHubPeer$"},
		Env: []string{"CODENAME_E2E_R6_GITHUB_PEER=1", "CODENAME_E2E_R6_SLOW_BUILD=" + os.Getenv("CODENAME_E2E_R6_SLOW_BUILD")},
	}, &container.HostConfig{ReadonlyRootfs: true, Mounts: []mount.Mount{r6Bind(dir, "/peer", true)}})
}

func (r *r6Lab) startRegistry(ctx context.Context, publicPull bool) {
	r.t.Helper()
	dir := r.peerDirectory("registry", r.host("registry"))
	r.registryPassword = rand.Text()
	hash, err := bcrypt.GenerateFromPassword([]byte(r.registryPassword), bcrypt.DefaultCost)
	require(r.t, err)
	require(r.t, os.WriteFile(filepath.Join(dir, "htpasswd"), append([]byte(r6RegistryUser+":"+string(hash)), '\n'), 0o600))
	if publicPull {
		r.startRegistryPullProxy(ctx, dir)
		return
	}
	r.startContainer(ctx, "registry", r.addresses["registry"], &container.Config{
		Image: testkit.AuthenticatedRegistryImage,
		Env: []string{"REGISTRY_HTTP_TLS_CERTIFICATE=/peer/server.pem", "REGISTRY_HTTP_TLS_KEY=/peer/server-key.pem",
			"REGISTRY_AUTH=htpasswd", "REGISTRY_AUTH_HTPASSWD_PATH=/peer/htpasswd", "REGISTRY_AUTH_HTPASSWD_REALM=r6",
			"REGISTRY_LOG_ACCESSLOG_DISABLED=true"},
	}, &container.HostConfig{Mounts: []mount.Mount{r6Bind(dir, "/peer", true)}})
}

func (r *r6Lab) startBuilder(ctx context.Context, release bool) {
	r.t.Helper()
	// The DinD entrypoint mounts its own /tmp, so share the builder files outside it.
	var err error
	r.builderDir, err = os.MkdirTemp("/var/tmp", "cn-e2e-r6-builder-")
	require(r.t, err)
	r.t.Cleanup(func() { require(r.t, os.RemoveAll(r.builderDir)) })
	r.builderSocket = filepath.Join(r.builderDir, "docker.sock")
	host := &container.HostConfig{Privileged: true, CgroupnsMode: container.CgroupnsModePrivate,
		Mounts: []mount.Mount{r6Bind(r.builderDir, r.builderDir, false)}}
	var address netip.Addr
	driver := "native"
	if release {
		address = r.hostAddress(echoHost).Next()
		// Frequent managed-isolation probes start the pinned firewall helper on this disposable daemon.
		host.Tmpfs = map[string]string{"/var/lib/docker": "size=3g,exec"}
		driver = "overlayfs"
		host.ExtraHosts = []string{r6GitHubHost + ":" + r.githubIP.String(), r.host("registry") + ":" + r.hostAddress("registry").String()}
	}
	r.builderContainer = r.startContainer(ctx, "builder", address, &container.Config{
		Image: buildkit.NetworkImage, Cmd: []string{"dockerd", "--host=unix://" + r.builderSocket, "--group=" +
			strconv.Itoa(os.Getgid()), "--storage-driver=" + driver},
		Env: []string{"DOCKER_TLS_CERTDIR="},
	}, host)
	inner, err := client.New(client.WithHost("unix://" + r.builderSocket))
	require(r.t, err)
	r.t.Cleanup(func() { require(r.t, inner.Close()) })
	r.wait(ctx, "private builder Docker socket", func(ctx context.Context) bool {
		_, err := inner.Ping(ctx, client.PingOptions{})
		return err == nil
	})
	for _, image := range []string{buildkit.Image, buildkit.NetworkImage} {
		require(r.t, testkit.LoadLocalPinnedImage(ctx, r.docker, inner, image))
	}
}

func r6Bind(source, target string, readOnly bool) mount.Mount {
	return mount.Mount{Type: mount.TypeBind, Source: source, Target: target, ReadOnly: readOnly}
}

func (r *r6Lab) peerDirectory(service, host string) string {
	r.t.Helper()
	dir := filepath.Join(r.dir, service)
	require(r.t, os.Mkdir(dir, 0o700))
	cert, key := r.issue(host)
	defer clear(key)
	require(r.t, os.WriteFile(filepath.Join(dir, "server.pem"), cert, 0o644))
	require(r.t, os.WriteFile(filepath.Join(dir, "server-key.pem"), key, 0o600))
	return dir
}

func (r *r6Lab) startContainer(ctx context.Context, service string, address netip.Addr, config *container.Config, host *container.HostConfig) string {
	r.t.Helper()
	name := r.name + "-" + service
	config.Labels = maps.Clone(r.labels)
	config.Labels["codename.example/e2e-lab"] = r.name
	host.NetworkMode = "none"
	host.LogConfig = container.LogConfig{Type: "none"}
	options := client.ContainerCreateOptions{Name: name, Config: config, HostConfig: host}
	if address.IsValid() {
		host.NetworkMode = container.NetworkMode(r.name)
		options.NetworkingConfig = &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{
			r.name: {IPAMConfig: &network.EndpointIPAMConfig{IPv4Address: address}, Aliases: []string{r.host(service)}},
		}}
	}
	created, err := r.docker.ContainerCreate(ctx, options)
	require(r.t, err)
	r.t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		before, err := r.docker.ContainerInspect(cleanup, created.ID, client.ContainerInspectOptions{})
		if err != nil {
			r.t.Errorf("inspect lab %s before removal: %v", service, err)
		}
		_, err = r.docker.ContainerRemove(cleanup, created.ID, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
		if err != nil && !errdefs.IsNotFound(err) {
			r.t.Errorf("remove lab %s container: %v", service, err)
		}
		_, err = r.docker.ContainerInspect(cleanup, created.ID, client.ContainerInspectOptions{})
		if !errdefs.IsNotFound(err) {
			r.t.Errorf("lab %s container removal unverified: %v", service, err)
		}
		for _, mounted := range before.Container.Mounts {
			if mounted.Type == mount.TypeVolume {
				_, err := r.docker.VolumeInspect(cleanup, mounted.Name, client.VolumeInspectOptions{})
				if !errdefs.IsNotFound(err) {
					r.t.Errorf("lab %s volume removal unverified: %v", service, err)
				}
			}
		}
	})
	_, err = r.docker.ContainerStart(ctx, created.ID, client.ContainerStartOptions{})
	require(r.t, err)
	return created.ID
}

func (r *r6Lab) wait(ctx context.Context, service string, probe func(context.Context) bool) {
	r.t.Helper()
	ready, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		try, done := context.WithTimeout(ready, 2*time.Second)
		ok := probe(try)
		done()
		if ok {
			return
		}
		select {
		case <-ready.Done():
			r.t.Fatalf("lab %s did not become ready: %v", service, ready.Err())
		case <-ticker.C:
		}
	}
}

// probeCall connects to the selected lab peer without requiring DNS changes on the test host.
// Product roles use their normal egress implementation and the lab's private hosts entries.
func (r *r6Lab) probeCall(origin string, address netip.Addr, port string) func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error) {
	r.t.Helper()
	base, err := url.Parse(origin)
	require(r.t, err)
	roots := x509.NewCertPool()
	roots.AddCert(r.ca)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: base.Hostname(), MinVersion: tls.VersionTLS12}}
	r.t.Cleanup(transport.CloseIdleConnections)
	httpClient := &http.Client{Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(ctx context.Context, scope, method, target string, header map[string][]string, body []byte) (int, map[string][]string, []byte, error) {
		peer, err := url.Parse(target)
		if err != nil || !strings.HasPrefix(scope, origin+"/") || peer.Scheme != "https" ||
			peer.Host != base.Host || peer.User != nil {
			return 0, nil, nil, errors.New("unexpected lab peer origin")
		}
		peer.Host = net.JoinHostPort(address.String(), port)
		req, err := http.NewRequestWithContext(ctx, method, peer.String(), bytes.NewReader(body))
		if err != nil {
			return 0, nil, nil, errors.New("invalid lab peer request")
		}
		req.Host = base.Host
		req.Header = http.Header(header).Clone()
		res, err := httpClient.Do(req)
		if err != nil {
			return 0, nil, nil, errors.New("lab peer request failed")
		}
		defer res.Body.Close()
		out, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
		return res.StatusCode, res.Header, out, err
	}
}
