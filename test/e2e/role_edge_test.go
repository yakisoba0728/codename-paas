//go:build linux && deploy && integration

package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/test/fixtures/websocket"
	"github.com/moby/moby/client"
)

const roleRouteHost = "runtime.e2e.example.test"

func prepareRoleEdge(s *fullStack) {
	prepareDeployStack(s)
	const relayDir = "/run/codename/edge"
	const relaySocket = relayDir + "/work.sock"
	const signerSocket = "/run/codename/sign/edge.sock"
	dir := filepath.Join(s.dir, "run", "edge")
	require(s.t, os.Mkdir(dir, 0o750))
	require(s.t, os.Chmod(dir, os.ModeSetgid|0o750))
	s.own(gatewayUID, "run/edge")
	s.roleOptions = map[string][]string{
		"signer": {"-e", "CODENAME_ROLE_CONFIG=/etc/codename/signer/server.json", "-e", "CODENAME_EDGE_SIGNER_SOCKET=" + signerSocket,
			"-e", "CODENAME_EDGE_SIGNER_WORKER_UID=" + strconv.Itoa(workerUID)},
		"worker": {"-v", dir + ":" + relayDir + ":ro", "-e", "CODENAME_EDGE_WORK_SOCKET=" + relaySocket,
			"-e", "CODENAME_EDGE_WORK_GATEWAY_UID=" + strconv.Itoa(gatewayUID), "-e", "CODENAME_EDGE_SIGNER_SOCKET=" + signerSocket,
			"-e", "CODENAME_EDGE_SIGNER_UID=" + strconv.Itoa(signerUID)},
		"gateway": {"-v", dir + ":" + relayDir},
	}
	s.gatewayEdge = &endpoint{relaySocket, workerUID}
}

type roleEdge struct {
	node               *stackNode
	client             *http.Client
	public, management string
	tls                *tls.Config
	acme               *roleACME
}

// startRoleEdge starts a real edge agent and Traefik. The only host listeners are on the stack's loopback address.
// Without acme, Traefik serves a lab certificate issued before the route exists. With acme, the stack's own Pebble CA
// issues the route's certificate over HTTP-01 once the product publishes the route.
func (s *fullStack) startRoleEdge(t *testing.T, ranges []map[string]any, acme bool) *roleEdge {
	t.Helper()
	root := filepath.Join(s.dir, "public-edge")
	require(t, os.MkdirAll(filepath.Join(root, "dynamic"), 0o755))
	r := &roleEdge{management: net.JoinHostPort(s.address.String(), "8081"), public: net.JoinHostPort(s.address.String(), "8444")}
	args := []string{"--api.insecure=true", "--entrypoints.traefik.address=" + r.management,
		"--entrypoints.websecure.address=" + r.public, "--providers.file.directory=/routes/dynamic", "--providers.file.watch=true"}
	mounts := []string{"-v", root + ":/routes:ro"}
	roots := s.lab.ca
	if acme {
		r.acme = s.startRoleACME(t)
		args = append(args, r.acme.traefikArgs()...)
		mounts = append(mounts, r.acme.traefikMounts()...)
	} else {
		cert, key := s.lab.issue(roleRouteHost)
		defer clear(key)
		require(t, os.WriteFile(filepath.Join(root, "tls.crt"), cert, 0o644))
		require(t, os.WriteFile(filepath.Join(root, "tls.key"), key, 0o600))
		require(t, os.WriteFile(filepath.Join(root, "dynamic", "tls.yml"), []byte(`tls:
  certificates:
    - certFile: /routes/tls.crt
      keyFile: /routes/tls.key
`), 0o644))
	}
	const role = "public-edge"
	s.removeOnCleanup(role)
	s.run(append(append([]string{"-d", "--name", s.container(role), "--network", "host", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--user", fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid())}, mounts...),
		append([]string{pinnedImage(t, "traefik")}, args...)...)...)
	management := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	s.wait("the edge management listener", role, func() bool {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+r.management+"/api/version", nil)
		require(t, err)
		res, err := management.Do(req)
		if err != nil {
			return false
		}
		_ = res.Body.Close()
		return res.StatusCode == http.StatusOK
	})
	caPath := filepath.Join(root, "trusted.pem")
	pool := x509.NewCertPool()
	trusted := pemBlock("CERTIFICATE", roots.Raw)
	probeTimeout := 10
	if acme {
		pool, trusted, probeTimeout = r.acme.roots, r.acme.rootPEM, roleACMEProbeSeconds
	} else {
		pool.AddCert(roots)
	}
	require(t, os.WriteFile(caPath, trusted, 0o644))
	r.node = s.registerNode(t, "serving-edge", testkit.DinDNode{}, "edge")
	r.node.startSession(t, map[string]any{
		"role": "edge", "runtime": "docker", "installationId": s.installation, "targetId": r.node.target,
		"enrollmentFile": filepath.Join(r.node.dir, "session.json"),
		"edge": map[string]any{"directory": root, "listener": r.public, "traefikApi": r.management,
			"entryPoint": "websecure", "acmeResolver": roleACMEResolver, "probeTimeoutSeconds": probeTimeout, "peerRanges": ranges},
	}, []string{"SSL_CERT_FILE=" + caPath})
	r.tls = &tls.Config{RootCAs: pool, ServerName: roleRouteHost, MinVersion: tls.VersionTLS12}
	transport := &http.Transport{TLSClientConfig: r.tls, DisableCompression: true}
	t.Cleanup(transport.CloseIdleConnections)
	r.client = &http.Client{Transport: transport, Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return r
}

func (s *fullStack) nodeRouteNetwork(t *testing.T, daemon testkit.DinDNode) (address, gateway netip.Addr) {
	t.Helper()
	name := daemon.Name + "-net"
	inspected, err := s.engine.ContainerInspect(s.ctx, daemon.Name, client.ContainerInspectOptions{})
	require(t, err)
	network, err := s.engine.NetworkInspect(s.ctx, name, client.NetworkInspectOptions{})
	require(t, err)
	address = inspected.Container.NetworkSettings.Networks[name].IPAddress
	gateway = network.Network.IPAM.Config[0].Gateway
	if !address.IsPrivate() || !gateway.IsPrivate() {
		t.Fatal("node data path needs the private address and gateway of its owned DinD network")
	}
	return address, gateway
}

func (r *deployTenant) enrollRouteWorkload(t *testing.T, name string, daemon testkit.DinDNode) *stackNode {
	t.Helper()
	r.connectRegistry(t, daemon)
	address, gateway := r.stack.nodeRouteNetwork(t, daemon)
	node := r.stack.registerNodeAt(t, name, daemon, "workload", address.String())
	config := node.workloadConfig(t)
	image := roleProbeImage(t)
	require(t, daemon.LoadPinnedImage(t.Context(), image))
	config["dockerUplink"] = map[string]any{"address": address, "peers": []netip.Addr{gateway}, "image": image}
	node.startSession(t, config, node.sessionEnvironment())
	return node
}

func roleProbeImage(t *testing.T) string {
	t.Helper()
	repository, digest, _ := strings.Cut(pinnedImage(t, "busybox"), "@")
	// The runtime's probe configuration takes a digest reference without a tag.
	if tag := strings.LastIndex(repository, ":"); tag > strings.LastIndex(repository, "/") {
		repository = repository[:tag]
	}
	return repository + "@" + digest
}

// prepareRoutedApp uses a fixture-owned host, like the preverified host in the product lifecycle fixture. The rollout
// still has to publish and confirm the route over the edge session for every serving revision.
func prepareRoutedApp(t *testing.T, count int) (*deployTenant, *roleEdge, []*stackNode, ed25519.PrivateKey) {
	t.Helper()
	return prepareRoutedProfile(t, "standard", count)
}

func prepareRoutedProfile(t *testing.T, isolation string, count int) (*deployTenant, *roleEdge, []*stackNode, ed25519.PrivateKey) {
	t.Helper()
	return prepareRouted(t, isolation, count, false)
}

func prepareRouted(t *testing.T, isolation string, count int, acme bool) (*deployTenant, *roleEdge, []*stackNode, ed25519.PrivateKey) {
	t.Helper()
	s := startStackProfile(t, isolation, prepareRoleEdge)
	r := prepareDeployTenant(t, s, "e2e/role-routed")
	key := newRoleDeploy(t, s, r)
	daemons := s.daemons()
	ranges := make([]map[string]any, 0, count)
	for _, daemon := range daemons[:count] {
		address, _ := s.nodeRouteNetwork(t, daemon)
		ranges = append(ranges, map[string]any{"address": address, "first": 32768, "last": 65535})
	}
	edge := s.startRoleEdge(t, ranges, acme)
	nodes := make([]*stackNode, 0, count)
	servers := make([]string, 0, count)
	for i, daemon := range daemons[:count] {
		node := r.enrollRouteWorkload(t, fmt.Sprintf("routed-workload-%d", i), daemon)
		nodes = append(nodes, node)
		servers = append(servers, node.server.String())
	}
	r.node = nodes[0]
	env, group := s.deployGroup(t, edge.node.server, servers...)
	r.environment, r.group = env, group.String()
	spec := r.appSpec()
	placement := spec["placements"].([]map[string]any)[0]
	placement["replicas"] = count
	placement["rollout"] = map[string]any{"minReadySeconds": 2, "drainTimeout": 5}
	s.applyDeclaration(t, env, "Application", "deploy-app", spec)
	r.application = s.namedUID(t, env+"/applications", "deploy-app").String()
	require(t, s.admin.QueryRow(s.ctx, `SELECT id::text FROM codename.placements WHERE org_id=$1 AND application_id=$2 AND name='default'`,
		s.org, r.application).Scan(&r.placement))
	r.seedApprovedRoute(t)
	return r, edge, nodes, key
}

func (r *deployTenant) seedApprovedRoute(t *testing.T) {
	t.Helper()
	s := r.stack
	id := newWorkID(t)
	_, err := s.admin.Exec(s.ctx, `WITH reserved AS (
 INSERT INTO codename.host_reservations(host,installation_id,org_id,route_id,reservation_kind,reservation_generation)
 VALUES ($1,$2,$3,$4,'route',1)
), route AS (
 INSERT INTO codename.routes (org_id,project_id,environment_id,application_id,service_id,id,name,host,port_name,
 exposure_mode,dns_mode,routing_mode,selected_group_id)
 SELECT org_id,project_id,environment_id,application_id,service_id,$4,'routed-app',$1,'http','edge','manual','single',group_id
 FROM codename.placements WHERE org_id=$3 AND application_id=$5 RETURNING org_id,project_id,environment_id,id,selected_group_id
)
INSERT INTO codename.route_groups (org_id,project_id,environment_id,route_id,group_id)
SELECT org_id,project_id,environment_id,id,selected_group_id FROM route`,
		roleRouteHost, s.installation, s.org, id, r.application)
	require(t, err)
}

func (r *deployTenant) installRoleImage(t *testing.T, variant string, key ed25519.PrivateKey) string {
	t.Helper()
	layout, digest := r.stack.deployImageVariant(t, variant)
	r.publishImage(t, layout, digest, variant, key)
	r.submitArtifact(t, digest)
	return digest
}

func (r *roleEdge) request(ctx context.Context) (string, string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+r.public+"/", nil)
	if err != nil {
		return "", "", 0, err
	}
	req.Host = roleRouteHost
	res, err := r.client.Do(req)
	if err != nil {
		return "", "", 0, err
	}
	defer func() { _ = res.Body.Close() }()
	_, err = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	return res.Header.Get("X-Codename-Fixture-Variant"), res.Header.Get("X-Codename-Fixture-Instance"), res.StatusCode, err
}

func (r *deployTenant) checkRouteGeneration(t *testing.T, operation server.UID) work.ID {
	t.Helper()
	var route work.ID
	var generation int
	require(t, r.stack.admin.QueryRow(t.Context(), `SELECT rt.id,rt.route_generation FROM codename.routes rt
WHERE rt.org_id=$1 AND rt.application_id=$2 AND EXISTS (
 SELECT FROM codename.step_signing_intents i JOIN codename.signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
 JOIN codename.work_receipts w USING (org_id,operation_id,step_no,sequence_no)
 WHERE i.org_id=rt.org_id AND i.operation_id=$3 AND i.authorized_action='ApplyRoute' AND i.resource_id=rt.id
 AND w.phase='Completed' AND coalesce(w.result_code,'')='')`, r.stack.org, r.application, operation).Scan(&route, &generation))
	var view server.Route
	decode(t, r.owner.get(t, "read serving route generation", r.environment+"/routes/"+route.String()), http.StatusOK, "serving route", &view)
	if generation <= 1 || int(view.Metadata.Generation) != generation || view.Spec.Host != roleRouteHost {
		t.Fatal("edge route generation has no matching management view")
	}
	return route
}

// TestE2E04 is the Docker half of E2E-04: the released edge Traefik orders the route's certificate from the stack's
// Pebble CA when the product publishes the route, and the journey verifies HTTPS and WSS against that issuer only. The
// Kubernetes half runs in the disposable Gateway profile (TestK3sProductRollout, see run.py).
func TestE2E04(t *testing.T) {
	r, edge, _, key := prepareRouted(t, "standard", 1, true)
	digest := r.installRoleImage(t, "route", key)
	operation := r.releaseImage(t, digest)
	r.stack.waitProductOperation(t, operation.Metadata.Uid, server.OperationPhaseSucceeded)
	route := r.checkRouteGeneration(t, operation.Metadata.Uid)
	variant, _, status, err := edge.request(t.Context())
	require(t, err)
	if status != http.StatusOK || variant != "route" {
		t.Fatalf("external HTTPS returned status %d for variant %q", status, variant)
	}
	leaf := edge.checkIssued(t)
	r.waitCertificateExpiry(t, route, leaf)
	edge.checkWebSocket(t)
	assertRoleCanaries(t, r.stack)
	t.Logf("제품 라우트 %s의 서명 ApplyRoute 완료 영수증과 세대 뒤, 에지 Traefik이 Pebble ACME HTTP-01로 발급받은 인증서(일련번호 %x, 만료 %s)로 HTTPS·WSS 응답",
		route, leaf.SerialNumber, leaf.NotAfter.Format(time.RFC3339))
}

func (r *roleEdge) checkWebSocket(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+r.public+"/ws", nil)
	require(t, err)
	req.Host = roleRouteHost
	key := websocket.NewKey()
	req.Header.Set("Origin", "https://"+roleRouteHost)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	transport := &http.Transport{TLSClientConfig: r.tls, DialContext: testkit.LoopbackDialer(netip.MustParseAddr("127.0.0.1"))}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: r.client.CheckRedirect}
	res, err := client.Do(req)
	require(t, err)
	defer func() { _ = res.Body.Close() }()
	stream, ok := res.Body.(io.ReadWriteCloser)
	if !ok || res.StatusCode != http.StatusSwitchingProtocols ||
		!strings.EqualFold(res.Header.Get("Upgrade"), "websocket") ||
		res.Header.Get("Sec-WebSocket-Accept") != websocket.AcceptKey(key) {
		t.Fatalf("the edge did not upgrade to WebSocket: HTTP %d", res.StatusCode)
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()
	const message = "codename-role-websocket"
	require(t, websocket.WriteText(stream, message, true))
	answer, err := websocket.ReadText(stream, false)
	require(t, err)
	if answer != message {
		t.Fatal("the deployed workload did not echo the WebSocket frame through TLS")
	}
}
