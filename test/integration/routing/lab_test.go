//go:build integration

package routing_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"

	"github.com/codename-dev/codename/internal/adapters/traefik"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
)

const (
	appHost    = "app.r5b.test"
	tunnelHost = "tunnel.r5b.test"
	adminHost  = "manage.r5b.ts.net"
)

type lab struct {
	t         *testing.T
	run       string
	certs     string
	image     string
	bridge    *client.Client
	ca        *x509.CertPool
	issuerPEM []byte
	// agent is the edge agent that startEdgeAgent runs.
	agent testcontainers.Container
}

func openLab(t *testing.T) *lab {
	t.Helper()
	run := os.Getenv("CN_R5B_RUN_ID")
	if run == "" {
		t.Skip("실제 Traefik 시험은 deploy/lab/access/run.sh로 실행합니다.")
	}
	if !strings.HasPrefix(run, "cn-r5b-") {
		t.Fatal("시험 리소스에 cn-r5b- 접두어가 필요합니다.")
	}
	certs := os.Getenv("CN_R5B_CERTS")
	ca := openCA(t, certs)
	bridge, err := client.New(client.WithHost("unix:///var/run/docker.sock"))
	check(t, err)
	t.Cleanup(func() {
		if err := bridge.Close(); err != nil {
			t.Error(err)
		}
	})
	return &lab{t: t, run: run, certs: certs, image: os.Getenv("CN_R5B_TRAEFIK"), bridge: bridge, ca: ca}
}

func openCA(t *testing.T, directory string) *x509.CertPool {
	t.Helper()
	root, err := os.OpenRoot(directory)
	check(t, err)
	defer func() { check(t, root.Close()) }()
	caPEM, err := root.ReadFile("ca.pem")
	check(t, err)
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(caPEM) {
		t.Fatal("로컬 시험 CA를 읽을 수 없습니다.")
	}
	return ca
}

func (l *lab) labels() map[string]string {
	return map[string]string{"codename.example/test-run": l.run}
}

func (l *lab) network(name string, internal bool) string {
	l.t.Helper()
	name = l.run + "-" + name
	created, err := l.bridge.NetworkCreate(l.t.Context(), name, client.NetworkCreateOptions{
		Driver: "bridge", Internal: internal, Labels: l.labels(),
	})
	check(l.t, err)
	l.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := l.bridge.NetworkRemove(ctx, created.ID, client.NetworkRemoveOptions{}); err != nil {
			l.t.Error(err)
		}
	})
	return name
}

func (l *lab) container(name, bridge, image string, cmd []string, configure func(*testcontainers.ContainerRequest)) testcontainers.Container {
	l.t.Helper()
	result, err := testcontainers.Run(l.t.Context(), image, testcontainers.CustomizeRequestOption(func(r *testcontainers.GenericContainerRequest) error {
		r.Name = l.run + "-" + name
		r.Labels = l.labels()
		r.Networks = []string{bridge}
		r.Cmd = cmd
		if configure != nil {
			configure(&r.ContainerRequest)
		}
		return nil
	}))
	testcontainers.CleanupContainer(l.t, result, testcontainers.StopTimeout(time.Second))
	if err != nil {
		l.t.Fatal(err)
	}
	return result
}

func (l *lab) backend(name, bridge, body string) string {
	l.t.Helper()
	instance := l.container(name, bridge, testkit.OCIImage, []string{"httpd", "-f", "-p", "8080", "-h", "/www"}, func(r *testcontainers.ContainerRequest) {
		r.Files = []testcontainers.ContainerFile{{Reader: strings.NewReader(body), ContainerFilePath: "/www/index.html", FileMode: 0o644}}
	})
	l.expectNoPublication(instance)
	return l.ip(instance)
}

func (l *lab) ip(instance testcontainers.Container) string {
	l.t.Helper()
	ip, err := instance.ContainerIP(l.t.Context())
	check(l.t, err)
	return ip
}

func (l *lab) expectNoPublication(instance testcontainers.Container) {
	l.t.Helper()
	info, err := l.bridge.ContainerInspect(l.t.Context(), instance.GetContainerID(), client.ContainerInspectOptions{})
	check(l.t, err)
	for port, bindings := range info.Container.NetworkSettings.Ports {
		if len(bindings) != 0 {
			l.t.Fatalf("사설 컨테이너의 포트가 호스트에 게시됨: %s %v", port, bindings)
		}
	}
}

const tlsConfig = `tls:
  stores:
    default:
      defaultCertificate:
        certFile: /test-tls/server.pem
        keyFile: /test-tls/server.key
`

const (
	managementPort = "9000"
	probeAPI       = "http://127.0.0.1:" + managementPort + "/api/http/routers"
)

func managementEntryPoint(agentAPI bool) string {
	host := "127.0.0.1"
	if agentAPI {
		host = ""
	}
	return "--entrypoints.traefik.address=" + net.JoinHostPort(host, managementPort)
}

type proxy struct {
	instance testcontainers.Container
	lab      *lab
	address  string
	ip       string
	port     string
	client   *http.Client
	https    bool
}

func (l *lab) startProxy(name, bridge, root, sni string, publish, agentAPI bool) proxy {
	l.t.Helper()
	dynamic := filepath.Join(root, "dynamic")
	makeDir(l.t, dynamic)
	port := "8080"
	args := []string{"--entrypoints." + name + ".address=:"}
	if sni != "" {
		port = "8443"
		writeConfig(l.t, dynamic, "tls.yml", tlsConfig)
	}
	args[0] += port
	args = append(args, "--providers.file.directory=/dynamic", "--api.insecure=true", managementEntryPoint(agentAPI))
	if sni != "" {
		args = append(args, "--entrypoints."+name+".http.tls=true")
	}

	instance := l.container(name, bridge, l.image, args, func(r *testcontainers.ContainerRequest) {
		r.HostConfigModifier = func(c *container.HostConfig) {
			c.Mounts = []mount.Mount{{Type: mount.TypeBind, Source: dynamic, Target: "/dynamic", ReadOnly: true}}
			if sni != "" {
				c.Mounts = append(c.Mounts, mount.Mount{Type: mount.TypeBind, Source: l.certs, Target: "/test-tls", ReadOnly: true})
			}
			if publish {
				c.PortBindings = network.PortMap{network.MustParsePort(port + "/tcp"): {{HostIP: netip.MustParseAddr("127.0.0.1")}}}
			}
		}
		if publish {
			r.ExposedPorts = []string{port + "/tcp"}
		}
	})
	ip := l.ip(instance)
	address := net.JoinHostPort(ip, port)
	if publish {
		mapped, err := instance.MappedPort(l.t.Context(), port+"/tcp")
		check(l.t, err)
		address = net.JoinHostPort("127.0.0.1", mapped.Port())
	} else {
		l.expectNoPublication(instance)
	}
	transport := &http.Transport{DisableKeepAlives: true}
	if sni != "" {
		transport.TLSClientConfig = &tls.Config{RootCAs: l.ca, ServerName: sni, MinVersion: tls.VersionTLS12}
	}
	l.t.Cleanup(transport.CloseIdleConnections)
	return proxy{lab: l, instance: instance, address: address, ip: ip, port: port, https: sni != "", client: &http.Client{
		Transport: transport, Timeout: time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type reply struct {
	traefik.ProbeResponse
	body string
	tls  bool
}

func (p proxy) request(ctx context.Context, host runtime.ApprovedHostname, path string) (reply, error) {
	scheme := "http://"
	if p.https {
		scheme = "https://"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+p.address+path, nil)
	if err != nil {
		return reply{}, err
	}
	req.Host = string(host)
	req.Header.Set("X-Forwarded-Host", adminHost)
	res, err := p.client.Do(req)
	if err != nil {
		return reply{}, err
	}
	body, readErr := io.ReadAll(io.LimitReader(res.Body, 4096))
	closeErr := res.Body.Close()
	revision, stateErr := loadedRevision(ctx, p.instance, string(host))
	if res.Header.Get("X-Codename-Route-Revision") != "" {
		stateErr = errors.Join(stateErr, errors.New("public route injected a revision header"))
	}
	return reply{ProbeResponse: traefik.ProbeResponse{StatusCode: res.StatusCode, Revision: revision},
		body: string(body), tls: res.TLS != nil && len(res.TLS.VerifiedChains) != 0}, errors.Join(readErr, closeErr, stateErr)
}

func loadedRevision(ctx context.Context, instance testcontainers.Container, host string) (string, error) {
	code, output, err := instance.Exec(ctx, []string{"wget", "-qO-", probeAPI}, tcexec.Multiplexed())
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", errors.New("could not read the local Traefik provider state")
	}
	return probe.TraefikRevision(output, host)
}

func (p proxy) renderer(root, entry string) *traefik.Renderer {
	p.lab.t.Helper()
	r, err := traefik.New(p.lab.t.Context(), root, func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
		res, err := p.request(ctx, host, "/")
		return res.ProbeResponse, err
	}, traefik.Options{EntryPoint: entry, ReservedHosts: []runtime.ApprovedHostname{adminHost}, ProbeTimeout: 4 * time.Second})
	check(p.lab.t, err)
	p.lab.t.Cleanup(func() {
		if err := r.Close(); err != nil {
			p.lab.t.Error(err)
		}
	})
	return r
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func makeDir(t *testing.T, path string) {
	t.Helper()
	check(t, os.MkdirAll(path, 0o755))
}

func writeConfig(t *testing.T, root, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}
