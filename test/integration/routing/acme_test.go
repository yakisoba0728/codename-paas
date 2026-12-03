//go:build integration

package routing_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/testcontainers/testcontainers-go"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/codename-dev/codename/internal/adapters/traefik"
	"github.com/codename-dev/codename/internal/domain/routing"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/egress"
)

const acmeHost = "acme.r5b.test"

const pebbleConfig = `{"pebble":{
	"listenAddress":"0.0.0.0:14000","managementListenAddress":"0.0.0.0:15000",
	"certificate":"/fixture/server.pem","privateKey":"/fixture/server.key",
	"httpPort":5002,"tlsPort":5001,"keyAlgorithm":"ecdsa",
	"profiles":{"default":{"description":"Codename HTTP-01 renewal fixture","validityPeriod":900}}
}}`

type acmeLab struct {
	lab        *lab
	dns        challengeDNS
	edge       testcontainers.Container
	probe      acmeProbe
	storageDir string
	active     routing.DockerRouteEvidence
}

func startACMELab(t *testing.T) acmeLab {
	t.Helper()
	l := openLab(t)
	network := l.network("acme", true)
	dns, issuer := l.startACMEAuthorities(network)
	application := l.startACMEApplication(network)
	edge, renderer, probe, storageDir := l.startACMEEdge(network, issuer)
	tunnel := l.startACMETunnel(network, l.ip(edge))
	dns.addAddress(acmeHost, l.ip(tunnel))

	spec := newChange(30, acmeHost, routing.DirectEdge, application.Host)
	spec.backend.ServicePort = application.Port
	spec.backend.Endpoints[0] = application
	spec.claim = proveTXT(t, spec.spec)
	active := apply(t, routing.NewDockerRoutes(renderer, nil), spec, routing.DockerRouteEvidence{}, routing.TraefikACME)
	return acmeLab{lab: l, dns: dns, edge: edge, probe: probe, storageDir: storageDir, active: active}
}

func TestPebbleHTTP01Provider(t *testing.T) {
	f := startACMELab(t)
	f.probe.sample(t.Context(), t)
	checkWebSocket(t, f.probe.openWebSocket(t))
	f.lab.assertACMELogsRedacted(f.edge, f.storageDir)
}

func TestPebbleHTTP01Renewal(t *testing.T) {
	f := startACMELab(t)
	l, dns, edge, probe, storageDir := f.lab, f.dns, f.edge, f.probe, f.storageDir
	before := probe.sample(t.Context(), t)
	t.Logf("터널 경유 HTTP-01 발급 확인, 일련번호=%x 만료=%s 세대=%d", before.cert.SerialNumber,
		before.cert.NotAfter.Format(time.RFC3339), f.active.Route.Resource.Generation)

	socket := probe.openWebSocket(t)
	checkWebSocket(t, socket)
	dns.hostCommand("set-servfail", acmeHost)
	l.waitForFailedRenewal(edge, probe, before)
	checkWebSocket(t, socket)
	dns.hostCommand("clear-servfail", acmeHost)
	renewed := waitForRenewal(t, probe, before)
	checkWebSocket(t, socket)
	t.Log("발급 직후 열린 WSS 연결에서 DNS 장애 중과 갱신 후 모두 pong을 확인했습니다.")
	l.assertACMELogsRedacted(edge, storageDir)
	t.Logf("DNS 복구 후 HTTP-01 갱신 확인, 일련번호=%x 만료=%s", renewed.SerialNumber, renewed.NotAfter.Format(time.RFC3339))
}

type challengeDNS struct {
	lab     *lab
	address string
	client  *http.Client
}

func (d challengeDNS) addAddress(host, ip string) {
	d.call("add-a", map[string]any{"host": host, "addresses": []string{ip}})
}

func (d challengeDNS) hostCommand(command, host string) {
	d.call(command, map[string]any{"host": host})
}

func (d challengeDNS) call(command string, input map[string]any) {
	d.lab.t.Helper()
	body, err := json.Marshal(input)
	check(d.lab.t, err)
	request, err := http.NewRequestWithContext(d.lab.t.Context(), http.MethodPost,
		"http://"+d.address+"/"+command, bytes.NewReader(body))
	check(d.lab.t, err)
	request.Header.Set("Content-Type", "application/json")
	response, err := d.client.Do(request)
	check(d.lab.t, err)
	check(d.lab.t, response.Body.Close())
	if response.StatusCode != http.StatusOK {
		d.lab.t.Fatalf("DNS 픽스처 %s 상태=%d", command, response.StatusCode)
	}
}

func (l *lab) startACMEAuthorities(network string) (challengeDNS, *x509.CertPool) {
	l.t.Helper()
	dnsImage, pebbleImage := os.Getenv("CN_R5B_CHALLENGE_DNS"), os.Getenv("CN_R5B_PEBBLE")
	if dnsImage == "" || pebbleImage == "" {
		l.t.Fatal("Pebble 고정 이미지가 필요합니다.")
	}
	dns := l.container("acme-dns", network, dnsImage, []string{
		"-defaultIPv4=", "-defaultIPv6=", "-http01=", "-https01=", "-tlsalpn01=",
	}, nil)
	dnsIP := l.ip(dns)
	config := l.t.TempDir()
	writeConfig(l.t, config, "pebble.json", pebbleConfig)
	pebble := l.container("acme-ca", network, pebbleImage,
		[]string{"-config", "/config/pebble.json", "-dnsserver", net.JoinHostPort(dnsIP, "8053")},
		func(r *testcontainers.ContainerRequest) {
			r.NetworkAliases = map[string][]string{network: {"pebble"}}
			r.Env = map[string]string{"PEBBLE_AUTHZREUSE": "0", "PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "0"}
			r.HostConfigModifier = func(c *container.HostConfig) {
				c.Mounts = []mount.Mount{
					{Type: mount.TypeBind, Source: l.certs, Target: "/fixture", ReadOnly: true},
					{Type: mount.TypeBind, Source: config, Target: "/config", ReadOnly: true},
				}
			}
		})
	l.expectNoPublication(dns)
	l.expectNoPublication(pebble)
	issuer := l.loadIssuer(pebble)
	l.checkACMEDirectory(pebble)
	return challengeDNS{l, net.JoinHostPort(dnsIP, "8055"), &http.Client{Timeout: 2 * time.Second}}, issuer
}

func (l *lab) checkACMEDirectory(pebble testcontainers.Container) {
	l.t.Helper()
	const host = "pebble.r5b.test"
	const address = "https://" + host + "/dir"
	endpoint, err := netip.ParseAddrPort(net.JoinHostPort(l.ip(pebble), "14000"))
	check(l.t, err)
	destination, err := egress.ApproveDestination(address)
	check(l.t, err)
	request := egress.BoundedRequest{Method: http.MethodGet, URL: address}
	response, err := egress.TestFixture(host, endpoint, l.ca).Do(l.t.Context(), destination, request)
	check(l.t, err)
	var directory map[string]json.RawMessage
	check(l.t, json.Unmarshal(response.Body, &directory))
	if response.Status != http.StatusOK || directory["newOrder"] == nil || directory["newNonce"] == nil {
		l.t.Fatal("Pebble ACME 디렉터리 응답이 올바르지 않습니다.")
	}
	untrusted := egress.TestFixture(host, endpoint, x509.NewCertPool())
	if _, err := untrusted.Do(l.t.Context(), destination, request); err == nil {
		l.t.Fatal("시험 CA를 신뢰하지 않는 egress가 Pebble TLS 요청을 허용했습니다.")
	}
}

func (l *lab) loadIssuer(pebble testcontainers.Container) *x509.CertPool {
	l.t.Helper()
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: l.ca, ServerName: "pebble",
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	url := "https://" + net.JoinHostPort(l.ip(pebble), "15000") + "/roots/0"
	roots := x509.NewCertPool()
	check(l.t, wait.PollUntilContextTimeout(l.t.Context(), 200*time.Millisecond, 15*time.Second, true,
		func(ctx context.Context) (bool, error) {
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				return false, err
			}
			response, err := client.Do(request)
			if err != nil {
				return false, nil
			}
			pem, err := io.ReadAll(io.LimitReader(response.Body, 32768))
			err = errors.Join(err, response.Body.Close())
			if err == nil && response.StatusCode == http.StatusOK && roots.AppendCertsFromPEM(pem) {
				l.issuerPEM = pem
				return true, nil
			}
			return false, err
		}))
	return roots
}

func (l *lab) startACMETraefik(bridge string, agentAPI bool) (testcontainers.Container, string) {
	l.t.Helper()
	root := l.t.TempDir()
	dynamic := filepath.Join(root, "dynamic")
	makeDir(l.t, dynamic)
	writeConfig(l.t, root, "acme.json", "{}")
	edge := l.container("acme-edge", bridge, l.image, []string{
		"--entrypoints.challenge.address=:5002", "--entrypoints.public.address=:8443",
		"--providers.file.directory=/dynamic", "--api.insecure=true", managementEntryPoint(agentAPI), "--log.level=INFO",
		"--certificatesresolvers.pebble.acme.email=acme@r5b.test",
		"--certificatesresolvers.pebble.acme.caserver=https://pebble:14000/dir",
		"--certificatesresolvers.pebble.acme.storage=/storage/acme.json",
		"--certificatesresolvers.pebble.acme.certificatesduration=1",
		"--certificatesresolvers.pebble.acme.httpchallenge.entrypoint=challenge",
	}, func(r *testcontainers.ContainerRequest) {
		r.Env = map[string]string{"LEGO_CA_CERTIFICATES": "/fixture/ca.pem"}
		r.HostConfigModifier = func(c *container.HostConfig) {
			c.Mounts = []mount.Mount{
				{Type: mount.TypeBind, Source: dynamic, Target: "/dynamic", ReadOnly: true},
				{Type: mount.TypeBind, Source: root, Target: "/storage"},
				{Type: mount.TypeBind, Source: l.certs, Target: "/fixture", ReadOnly: true},
			}
		}
	})
	l.expectNoPublication(edge)
	return edge, root
}

func (l *lab) startACMEEdge(bridge string, issuer *x509.CertPool) (testcontainers.Container, *traefik.Renderer, acmeProbe, string) {
	l.t.Helper()
	edge, root := l.startACMETraefik(bridge, false)
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: issuer, ServerName: acmeHost,
	}}
	l.t.Cleanup(transport.CloseIdleConnections)
	probe := acmeProbe{client: &http.Client{Transport: transport, Timeout: 2 * time.Second}, address: net.JoinHostPort(l.ip(edge), "8443"), instance: edge}
	renderer, err := traefik.New(l.t.Context(), root, func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
		sample, err := probe.read(ctx, string(host))
		return sample.route, err
	}, traefik.Options{EntryPoint: "public", ACMEResolver: "pebble", ProbeTimeout: 45 * time.Second})
	check(l.t, err)
	l.t.Cleanup(func() { check(l.t, renderer.Close()) })
	return edge, renderer, probe, root
}

func (l *lab) startACMETunnel(network, edgeIP string) testcontainers.Container {
	l.t.Helper()
	directory := l.t.TempDir()
	rule := "Host(`" + acmeHost + "`) && PathPrefix(`/.well-known/acme-challenge/`)"
	// The test tunnel forwards only the challenge path while DNS still targets it.
	writeConfig(l.t, directory, "challenge.yml", fmt.Sprintf(`http:
  routers:
    challenge:
      entryPoints: [tunnel]
      rule: %q
      service: edge
  services:
    edge:
      loadBalancer:
        servers:
          - url: "http://%s"
`, rule, net.JoinHostPort(edgeIP, "5002")))
	tunnel := l.container("acme-tunnel", network, l.image, []string{
		"--entrypoints.tunnel.address=:5002", "--providers.file.directory=/dynamic", "--api=false",
	}, func(r *testcontainers.ContainerRequest) {
		r.HostConfigModifier = func(c *container.HostConfig) {
			c.Mounts = []mount.Mount{{Type: mount.TypeBind, Source: directory, Target: "/dynamic", ReadOnly: true}}
		}
	})
	l.expectNoPublication(tunnel)
	return tunnel
}

type acmeProbe struct {
	instance testcontainers.Container
	client   *http.Client
	address  string
}

type acmeSample struct {
	route traefik.ProbeResponse
	cert  *x509.Certificate
	body  string
}

func (p acmeProbe) read(ctx context.Context, host string) (acmeSample, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+p.address+"/", nil)
	if err != nil {
		return acmeSample{}, err
	}
	req.Host = host
	response, err := p.client.Do(req)
	if err != nil {
		return acmeSample{}, err
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err = errors.Join(err, response.Body.Close()); err != nil {
		return acmeSample{}, err
	}
	if response.Header.Get("X-Codename-Route-Revision") != "" {
		return acmeSample{}, errors.New("public route injected a revision header")
	}
	revision, err := loadedRevision(ctx, p.instance, host)
	return acmeSample{route: traefik.ProbeResponse{StatusCode: response.StatusCode, Revision: revision},
		cert: response.TLS.PeerCertificates[0], body: string(body)}, err
}

func (p acmeProbe) sample(ctx context.Context, t *testing.T) acmeSample {
	t.Helper()
	sample, err := p.read(ctx, acmeHost)
	check(t, err)
	if sample.route.StatusCode != http.StatusOK || sample.route.Revision == "" || sample.body != "acme application" {
		t.Fatalf("인증서 검증 후 라우트 응답 상태=%d", sample.route.StatusCode)
	}
	check(t, sample.cert.VerifyHostname(acmeHost))
	return sample
}

func (l *lab) waitForFailedRenewal(edge testcontainers.Container, probe acmeProbe, before acmeSample) {
	l.t.Helper()
	check(l.t, wait.PollUntilContextTimeout(l.t.Context(), time.Second, 85*time.Second, true, func(ctx context.Context) (bool, error) {
		current := probe.sample(ctx, l.t)
		if current.route.Revision != before.route.Revision || current.cert.SerialNumber.Cmp(before.cert.SerialNumber) != 0 {
			l.t.Fatal("DNS 장애 중 정상 인증서 또는 라우트가 변경됐습니다.")
		}
		data, err := edgeLogs(ctx, edge)
		return bytes.Contains(data, []byte("Error renewing ACME certificate")) &&
			bytes.Contains(data, []byte(acmeHost)), err
	}))
	probe.sample(l.t.Context(), l.t)
	l.t.Log("DNS 장애로 갱신이 실패했고 기존 HTTPS 인증서와 라우트가 유지됐습니다.")
}

func waitForRenewal(t *testing.T, probe acmeProbe, before acmeSample) *x509.Certificate {
	t.Helper()
	var renewed *x509.Certificate
	check(t, wait.PollUntilContextTimeout(t.Context(), time.Second, 85*time.Second, true, func(ctx context.Context) (bool, error) {
		current := probe.sample(ctx, t)
		if current.route.Revision != before.route.Revision {
			t.Fatal("ACME 갱신 동안 라우트 개정이 변경됐습니다.")
		}
		renewed = current.cert
		return renewed.SerialNumber.Cmp(before.cert.SerialNumber) != 0 && renewed.NotAfter.After(before.cert.NotAfter), nil
	}))
	return renewed
}

func edgeLogs(ctx context.Context, edge testcontainers.Container) ([]byte, error) {
	logs, err := edge.Logs(ctx)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(logs, 1<<20))
	return data, errors.Join(err, logs.Close())
}

func (l *lab) assertACMELogsRedacted(edge testcontainers.Container, storageDir string) {
	l.t.Helper()
	root, err := os.OpenRoot(storageDir)
	check(l.t, err)
	defer func() { check(l.t, root.Close()) }()
	data, err := root.ReadFile("acme.json")
	check(l.t, err)
	defer clear(data)
	var config map[string]struct {
		Account      struct{ PrivateKey []byte }
		Certificates []struct{ Key []byte }
	}
	check(l.t, json.Unmarshal(data, &config))
	logs, err := edgeLogs(l.t.Context(), edge)
	check(l.t, err)
	resolver := config["pebble"]
	keys := [][]byte{resolver.Account.PrivateKey}
	for _, cert := range resolver.Certificates {
		keys = append(keys, cert.Key)
	}
	if len(keys) < 2 || len(keys[0]) == 0 {
		l.t.Fatal("ACME 계정 키 또는 발급 키가 저장되지 않았습니다.")
	}
	for _, key := range keys {
		if len(key) == 0 || bytes.Contains(logs, key) || bytes.Contains(logs, base64.StdEncoding.AppendEncode(nil, key)) {
			l.t.Fatal("ACME 키 저장 또는 로그 정제 확인에 실패했습니다.")
		}
		clear(key)
	}
}
