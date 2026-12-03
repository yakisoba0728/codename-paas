//go:build integration

package routing_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/cp/gateway"
	"github.com/codename-dev/codename/internal/domain/providers"
	"github.com/codename-dev/codename/internal/domain/routing"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/moby/moby/client"
)

const goodRoutePort = 18080
const badRoutePort = 18081

func TestApprovedRouteRiverDinDPebble(t *testing.T) {
	l := openLab(t)
	bridge := l.network("approved", true)
	backend := l.startDinDRouteBackend(bridge)
	keys := routeCertificates(t)
	db := openRouteDatabase(t, keys, backend)
	dns, issuer := l.startACMEAuthorities(bridge)
	edge, storage := l.startACMETraefik(bridge, true)
	edgeIP := l.ip(edge)
	dns.addAddress(acmeHost, edgeIP)
	public := routeAgentProxy{directory: storage,
		listener:   l.forwardRoutePort(net.JoinHostPort(edgeIP, "8443")),
		management: l.forwardRoutePort(net.JoinHostPort(edgeIP, managementPort)),
	}
	tunnel, tunnelConfig := l.openRouteTunnel(bridge)
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: issuer, ServerName: acmeHost,
	}}
	t.Cleanup(transport.CloseIdleConnections)
	probe := acmeProbe{instance: edge, client: &http.Client{Transport: transport, Timeout: 2 * time.Second}, address: public.listener}
	connector := fixtureRouteConnector{edge: probe, tunnel: tunnel}
	gatewayAddress := db.startRouteControl(keys, bootstrap.RouteNetworkRuntime{Connector: connector})
	logDirectory := l.startEdgeAgent(gatewayAddress, public, tunnelConfig, backend, keys, l.issuerPEM)
	db.waitForSpoolLog(logDirectory)

	challenge := db.challenge(backend)
	l.proveApprovedTXT(bridge, dns, challenge)
	created := db.applyRoute(1, backend, goodRoutePort, challenge, false)
	db.waitRoute(created, "Succeeded", 1)
	before := sampleApprovedRoute(t, probe)
	t.Logf("TXT 소유 증명, River 서명 작업, 에이전트 mTLS, Pebble HTTPS 확인, 세대=1 일련번호=%x", before.cert.SerialNumber)

	failed := db.applyRoute(2, backend, badRoutePort, routing.DNSChallenge{}, false)
	db.waitRoute(failed, "Failed", 1)
	after := sampleApprovedRoute(t, probe)
	if before.route.Revision != after.route.Revision || before.body != after.body || before.cert.SerialNumber.Cmp(after.cert.SerialNumber) != 0 {
		t.Fatalf("실패한 작업 뒤 이전 라우트가 복구되지 않았습니다. 이전=%+v 이후=%+v", before.route, after.route)
	}
	t.Log("DinD 개정의 백엔드 실패를 확인했고 PostgreSQL 관측 세대와 기존 HTTPS 응답을 유지했습니다.")

	db.seedCloudflareAccount()
	toTunnel := db.applyNetworkRoute("planRouteSet", manualRouteTransition(t, 3, backend, false))
	db.waitNetwork(toTunnel, "tunnel", "cloudflare", 4)
	tunnel.expect(acmeHost, "/", http.StatusOK, "approved DinD revision")

	toEdge := db.applyNetworkRoute("planRouteSet", manualRouteTransition(t, 4, backend, true))
	db.waitNetwork(toEdge, "edge", "edge", 4)
	sampleApprovedRoute(t, probe)
	tunnel.expect(acmeHost, "/", http.StatusNotFound, "")
	t.Log("에지와 터널 사이 양방향 전환에서 준비·회수 모두 서명된 에이전트 작업으로 실행했습니다.")

	deleted := db.applyRoute(5, "", 0, routing.DNSChallenge{}, true)
	db.waitDeleted(deleted)
	removed, err := probe.read(t.Context(), acmeHost)
	check(t, err)
	if removed.route.StatusCode != http.StatusNotFound || removed.route.Revision != "" {
		t.Fatalf("삭제 뒤 공개 경로 응답=%+v", removed.route)
	}
	db.verifyFinalizationReplay(deleted)
	t.Log("서명된 제거 완료 후 API가 라우트와 호스트 예약을 한 거래에서 지웠고, 다른 세대의 마무리를 거부했습니다.")
}

func (l *lab) openRouteTunnel(bridge string) (proxy, routeAgentProxy) {
	l.t.Helper()
	storage := l.t.TempDir()
	tunnel := l.startProxy("tunnel", bridge, storage, "", false, true)
	return tunnel, routeAgentProxy{directory: storage,
		listener:   l.forwardRoutePort(tunnel.address),
		management: l.forwardRoutePort(net.JoinHostPort(tunnel.ip, managementPort)),
	}
}

func (l *lab) forwardRoutePort(target string) string {
	t := l.t
	t.Helper()
	listener, stop, err := egress.LabForwardLoopback(t.Context(), target)
	check(t, err)
	t.Cleanup(func() { check(t, stop()) })
	return listener
}

func manualRouteTransition(t *testing.T, generation work.Generation, backend string, towardsEdge bool) ports.RouteNetworkInput {
	t.Helper()
	from, to := "edge", "tunnel"
	if towardsEdge {
		from, to = to, from
	}
	return ports.RouteNetworkInput{Generation: generation, PreviousTTL: 1, Credential: fixtureRouteCredential(), PathWork: ports.RoutePathWork{
		Prepare: canonicalRoutePath(t, backend, goodRoutePort, to, false),
		Retire:  canonicalRoutePath(t, "", 0, from, true),
		Discard: canonicalRoutePath(t, "", 0, to, true),
	}}
}

type fixtureRouteConnector struct {
	edge   acmeProbe
	tunnel proxy
}

func (fixtureRouteConnector) PrepareIngress(context.Context, ports.ApprovedStepRef, ports.RouteNetworkWork, bool) error {
	return nil
}

func (fixtureRouteConnector) WithdrawIngress(context.Context, ports.ApprovedStepRef, ports.RouteNetworkWork, bool) error {
	return nil
}

func (c fixtureRouteConnector) ProbePublic(ctx context.Context, _ ports.ApprovedStepRef, _ ports.RouteNetworkWork, path providers.Exposure) error {
	if path == providers.Tunnel {
		result, err := c.tunnel.request(ctx, acmeHost, "/")
		if err != nil || result.StatusCode != http.StatusOK || result.Revision == "" {
			return errcode.ROUTE002
		}
		return nil
	}
	result, err := c.edge.read(ctx, acmeHost)
	if err != nil || result.route.StatusCode != http.StatusOK || result.route.Revision == "" {
		return errcode.ROUTE002
	}
	return nil
}

func sampleApprovedRoute(t *testing.T, probe acmeProbe) acmeSample {
	t.Helper()
	sample, err := probe.read(t.Context(), acmeHost)
	check(t, err)
	check(t, sample.cert.VerifyHostname(acmeHost))
	if sample.route.StatusCode != http.StatusOK || sample.route.Revision == "" || sample.body != "approved DinD revision" {
		t.Fatalf("공개 응답=%+v 본문=%q", sample.route, sample.body)
	}
	return sample
}

func (l *lab) startDinDRouteBackend(bridge string) string {
	l.t.Helper()
	_, nodes := testkit.DinDWithOptions(l.t, testkit.DinDOptions{Prefix: strings.ToLower(l.run) + "-"})
	node := nodes[0]
	_, err := l.bridge.NetworkConnect(l.t.Context(), bridge, client.NetworkConnectOptions{Container: node.Name})
	check(l.t, err)
	l.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := l.bridge.NetworkDisconnect(ctx, bridge, client.NetworkDisconnectOptions{Container: node.Name})
		check(l.t, err)
	})
	info, err := l.bridge.ContainerInspect(l.t.Context(), node.Name, client.ContainerInspectOptions{})
	check(l.t, err)
	address := info.Container.NetworkSettings.Networks[bridge].IPAddress.String()
	_, err = node.Docker(l.t.Context(), "run", "-d", "--name", "cn-r5edge-approved", "-p", address+":18080:8080", node.ImageID,
		"sh", "-ec", "mkdir /www; printf 'approved DinD revision' >/www/index.html; exec httpd -f -p 8080 -h /www")
	check(l.t, err)
	_, err = node.Docker(l.t.Context(), "run", "-d", "--name", "cn-r5edge-failed", "-p", address+":18081:8080", node.ImageID, "false")
	check(l.t, err)
	return address
}

func (l *lab) proveApprovedTXT(bridge string, authoritative challengeDNS, challenge routing.DNSChallenge) {
	l.t.Helper()
	recursive := l.container("ownership-dns", bridge, os.Getenv("CN_R5B_CHALLENGE_DNS"),
		[]string{"-defaultIPv4=", "-defaultIPv6=", "-http01=", "-https01=", "-tlsalpn01="}, nil)
	public := challengeDNS{l, net.JoinHostPort(l.ip(recursive), "8055"), &http.Client{Timeout: 2 * time.Second}}
	host, token := challenge.Record()
	fields := map[string]any{"host": host + ".", "value": token}
	authoritative.call("set-txt", fields)
	public.call("set-txt", fields)
	authorityHost, _, err := net.SplitHostPort(authoritative.address)
	check(l.t, err)
	publicHost, _, err := net.SplitHostPort(public.address)
	check(l.t, err)
	observer := routing.ObserveTXT(egress.LabDNS(net.JoinHostPort(authorityHost, "8053")), egress.LabDNS(net.JoinHostPort(publicHost, "8053")))
	proof, err := challenge.Verify(l.t.Context(), observer, time.Now())
	check(l.t, err)
	if proof.Route != routeID(edgeRoute) || proof.Host != acmeHost {
		l.t.Fatal("권위 DNS와 별도 재귀 응답의 TXT가 승인 라우트에 결속되지 않았습니다.")
	}
}

func (db *routeDatabase) startRouteControl(keys routePKI, network bootstrap.RouteNetworkRuntime) string {
	t := db.t
	t.Helper()
	run, cancel := context.WithCancel(db.ctx)
	t.Cleanup(cancel)
	signStore, err := postgres.Open(run, db.roles["signer"], postgres.Signer, 3)
	check(t, err)
	t.Cleanup(signStore.Close)
	key, err := signing.NewEd25519(keys.work.Seed())
	check(t, err)
	apiStore, err := postgres.Open(run, db.roles["api"], postgres.API, 3)
	check(t, err)
	t.Cleanup(apiStore.Close)
	compatibility := agentwire.Compatibility{Version: "0.3.0", MinProtocol: 1, Protocol: 1, JournalSchema: 1,
		Capabilities: []string{workcodec.EdgeRouteCapability}}
	control := &bootstrap.GatewaySessionSigner{Store: signStore, Installation: routeID(edgeInstall), Key: key, Compatibility: compatibility}
	deps := bootstrap.GatewaySessionDependenciesFor(func(ctx context.Context, request cpipc.GatewaySessionRequest) (cpipc.GatewaySessionResult, error) {
		result, err := control.Call(ctx, request)
		if err != nil {
			t.Logf("signer 세션 요청 %s: %v (%v)", request.Action, err, errors.Unwrap(err))
		}
		return result, err
	}, control.Report)
	relay := &gateway.EdgeRelay{Relay: deps.Relay}
	deps.Relay = relay
	edgeSigner := bootstrap.EdgeSigner{Store: signStore, Installation: routeID(edgeInstall), Key: key}
	workerLogStore, err := postgres.OpenWorker(run, db.roles["worker"], routeID(edgeInstall), 3, 3*time.Minute)
	check(t, err)
	t.Cleanup(workerLogStore.Close)
	commitLogs, pullGrants, err := bootstrap.WorkerLogHandlers(workerLogStore, routeID(edgeInstall),
		[]ports.LogSource{{Organization: routeID(edgeOrg), Agent: routeID(edgeAgent), Application: routeID(edgeApp),
			Service: routeID(edgeService), Epoch: routeID(edgeLogEpoch), Kind: "runtime"}}, deps.EdgeSessions, edgeSigner.SignLogGrant)
	check(t, err)
	logAuthority, logGrants := bootstrap.GatewayLogHandlers(func(ctx context.Context, request cpipc.LogRequest) (uint64, error) {
		next, err := commitLogs(ctx, request)
		if err != nil {
			t.Logf("로그 수신: %v", err)
		}
		return next, err
	}, func(ctx context.Context, request ports.LogSession) ([][]byte, error) {
		grants, err := pullGrants(ctx, request)
		if err != nil {
			t.Logf("로그 grant: %v", err)
		}
		return grants, err
	})
	deps.Logs, deps.LogGrants = logAuthority, logGrants
	service, err := bootstrap.StartGateway(run, bootstrap.GatewayConfig{
		DatabaseDSN: db.roles["gateway"], Installation: routeID(edgeInstall), ListenAddress: "127.0.0.1:0",
		TLS: keys.server, ClientCA: keys.pool, Compatibility: compatibility,
		Actions: map[work.ActionKind]agentwire.ActionRequirement{work.ActionApplyRoute: workcodec.EdgeRouteRequirement()},
	}, deps)
	check(t, err)
	results := make(chan error, 1)
	go func() {
		results <- bootstrap.RunWorker(run, bootstrap.WorkerConfig{
			DatabaseDSN: db.roles["worker"], Installation: routeID(edgeInstall), Principal: ports.SubjectID(routeID(edgeWorker)),
			LeaseTTL: 3 * time.Minute, ScanInterval: 100 * time.Millisecond,
		}, bootstrap.WorkerDependencies{
			Signer: edgeSigner, EdgeRoutes: relay.Publish, RouteNetwork: network, Verifier: bootstrap.EdgeReceiptVerifier{Sessions: deps.EdgeSessions},
			FinalizeRoute: func(ctx context.Context, ref ports.RouteCompletion) error {
				return apiStore.FinalizeRoute(ctx, routeID(edgeInstall), ref)
			},
			Dispatch: func(ports.StepLeases, cpipc.StepSigner) ports.DispatchHandler {
				return func(context.Context, ports.DispatchNotice) error { return errcode.RES001 }
			},
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-results; !errors.Is(err, context.Canceled) {
			check(t, err)
		}
		check(t, service.Wait())
	})
	return service.Address
}
