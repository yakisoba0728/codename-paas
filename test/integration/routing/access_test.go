//go:build integration

package routing_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/traefik"
	"github.com/codename-dev/codename/internal/domain/routing"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
)

func TestTraefikAccessBoundaries(t *testing.T) {
	l := openLab(t)
	publicNet := l.network("public", false)
	tunnelNet := l.network("connector", true)
	tailNet := l.network("tailnet", true)
	publicRoot, tunnelRoot, tailRoot := t.TempDir(), t.TempDir(), t.TempDir()

	appIP := l.backend("app", publicNet, "direct application")
	tunnelIP := l.backend("tunnel-app", tunnelNet, "tunnel application")
	adminIP := l.backend("management", tailNet, "management")
	tailDynamic := filepath.Join(tailRoot, "dynamic")
	makeDir(t, tailDynamic)
	writeConfig(t, tailDynamic, "management.yml", fmt.Sprintf(managementRoute, adminHost, net.JoinHostPort(adminIP, "8080")))

	public := l.startProxy("edge", publicNet, publicRoot, appHost, true)
	tunnel := l.startProxy("connector", tunnelNet, tunnelRoot, "", false)
	tail := l.startProxy("tailnet", tailNet, tailRoot, adminHost, false)
	directRenderer := public.renderer(publicRoot, "edge")
	tunnelRenderer := tunnel.renderer(tunnelRoot, "connector")
	entry := routing.NewDockerRoutes(directRenderer, tunnelRenderer)

	direct := newChange(10, appHost, routing.DirectEdge, appIP)
	tunneled := newChange(11, tunnelHost, routing.CloudflareTunnel, tunnelIP)
	direct.claim = proveTXT(t, direct.spec)
	tunneled.claim = proveTXT(t, tunneled.spec)
	active := apply(t, entry, direct, routing.DockerRouteEvidence{}, routing.TraefikACME)
	apply(t, entry, tunneled, routing.DockerRouteEvidence{}, routing.Cloudflare)
	before := public.expect(appHost, "/", http.StatusOK, "direct application")
	tunnel.expect(tunnelHost, "/", http.StatusOK, "tunnel application")
	tail.expect(adminHost, "/api/v1/access", http.StatusOK, "management")

	for _, edge := range []proxy{public, tunnel} {
		edge.expect(adminHost, "/api/v1/access", http.StatusNotFound, "")
		edge.expect(adminHost, "/mcp", http.StatusNotFound, "")
		edge.expect(adminHost, "/dashboard/", http.StatusNotFound, "")
	}
	public.expect(tunnelHost, "/", http.StatusNotFound, "")
	tunnel.expect(appHost, "/", http.StatusNotFound, "")
	tail.expect(appHost, "/", http.StatusNotFound, "")
	l.checkNetworkIsolation(publicNet, public, tunnel, tail)

	l.checkRejectedAndFailedRoutes(publicNet, entry, active, direct)
	after := public.expect(appHost, "/", http.StatusOK, "direct application")
	if before.Revision == "" || before.Revision != after.Revision {
		t.Fatalf("복구 전후 라우팅 개정 불일치: %q, %q", before.Revision, after.Revision)
	}
	access := privateAccessEvidence(t)
	t.Logf("공개 에지와 커넥터 분리, 출처=%s, 진입=%s, 공개 관리 포트=%d, 정상 세대=%d",
		access.ManagementOrigin, access.Ingress, len(access.PublicManagementPorts), active.Route.Resource.Generation)
}

const managementRoute = "http:\n" +
	"  routers:\n    management:\n      entryPoints: [tailnet]\n" +
	"      rule: 'Host(`%s`)'\n      middlewares: [access]\n      service: management\n" +
	"  middlewares:\n    access:\n      replacePath:\n        path: /\n" +
	"  services:\n    management:\n      loadBalancer:\n        servers:\n        - url: http://%s\n"

func (p proxy) expect(host runtime.ApprovedHostname, path string, status int, body string) reply {
	p.lab.t.Helper()
	res, err := p.request(p.lab.t.Context(), host, path)
	check(p.lab.t, err)
	if res.StatusCode != status || (body != "" && res.body != body) || res.tls != p.https ||
		(status == http.StatusNotFound && res.Revision != "") {
		p.lab.t.Fatalf("호스트=%s 경로=%s 응답=%+v 기대=%d/%q", host, path, res, status, body)
	}
	return res
}

func (l *lab) checkNetworkIsolation(publicNet string, public, tunnel, tail proxy) {
	l.t.Helper()
	peer := l.container("public-peer", publicNet, testkit.OCIImage, []string{"sleep", "90"}, nil)
	for _, endpoint := range []proxy{public, tunnel, tail} {
		code, output, err := peer.Exec(l.t.Context(), []string{"timeout", "3", "nc", "-w", "2", endpoint.ip, endpoint.port})
		check(l.t, err)
		_, err = io.Copy(io.Discard, io.LimitReader(output, 4096))
		check(l.t, err)
		if (code == 0) != (endpoint == public) {
			l.t.Fatalf("공개 네트워크 접근 판정 주소=%s, 종료 코드=%d", endpoint.address, code)
		}
	}
}

type change struct {
	spec    routing.RouteSpec
	claim   routing.HostClaim
	backend routing.BackendBinding
}

func newChange(id byte, host runtime.ApprovedHostname, ingress routing.IngressPath, ip string) change {
	spec := routing.RouteSpec{
		Scope: routing.Scope{
			Installation: runtime.ID{1}, Organization: runtime.ID{2}, Environment: runtime.ID{3},
			Application: runtime.ID{4}, Target: runtime.TargetRef{Kind: work.RuntimeDocker, TargetID: runtime.ID{5}, AgentID: runtime.ID{6}},
		},
		Resource: runtime.ResourceRef{ID: runtime.ID{id}, Generation: 1, Fence: 1},
		Host:     host, Path: ingress, Service: "web", Port: "http",
	}
	return makeChange(spec, ip)
}

func makeChange(spec routing.RouteSpec, ip string) change {
	return change{
		spec: spec,
		claim: routing.HostClaim{Host: spec.Host, Installation: spec.Installation, Organization: spec.Organization,
			Route: spec.Resource.ID, VerifiedUntil: time.Now().Add(time.Minute)},
		backend: routing.BackendBinding{
			Scope: spec.Scope, Resource: spec.Resource, Path: spec.Path, Service: spec.Service, Port: spec.Port,
			ServicePort: 8080, Endpoints: []runtime.ApprovedEndpoint{{Host: ip, Port: 8080}},
			Capabilities: runtime.CapabilitySet{Runtime: work.RuntimeDocker},
		},
	}
}

func (c change) HostClaim(context.Context, runtime.ApprovedHostname) (routing.HostClaim, error) {
	return c.claim, nil
}

func (c change) Backend(context.Context, routing.RouteSpec) (routing.BackendBinding, error) {
	return c.backend, nil
}

type action struct{ intent runtime.RouteIntent }

func (a action) Kind() work.ActionKind            { return work.ActionApplyRoute }
func (a action) Resource() runtime.ResourceRef    { return a.intent.Resource }
func (a action) RouteIntent() runtime.RouteIntent { return a.intent }

func (c change) envelope(t *testing.T, intent runtime.RouteIntent) runtime.VerifiedEnvelope {
	t.Helper()
	envelope, err := runtime.BindVerifiedEnvelope(work.WorkKey{
		InstallationID: c.spec.Installation, OrganizationID: c.spec.Organization,
		OperationID: work.ID{7}, TargetID: c.spec.Target.TargetID,
	}, c.spec.Target, action{intent}, work.Digest{8})
	check(t, err)
	return envelope
}

func apply(t *testing.T, entry *routing.DockerRoutes, c change, last routing.DockerRouteEvidence, owner routing.CertificateOwner) routing.DockerRouteEvidence {
	t.Helper()
	plan, err := routing.Authorize(t.Context(), c, c.spec, time.Now())
	check(t, err)
	intent, err := plan.DockerIntent()
	check(t, err)
	evidence, err := entry.Apply(t.Context(), c, c.spec, last, c.envelope(t, intent))
	check(t, err)
	if evidence.Route.Resource != c.spec.Resource || evidence.Host != c.spec.Host ||
		evidence.Ingress != c.spec.Path || evidence.Certificate != owner || evidence.ConfirmedAt.IsZero() {
		t.Fatalf("라우팅 확인 증거=%+v", evidence)
	}
	return evidence
}

func (l *lab) checkRejectedAndFailedRoutes(publicNet string, entry *routing.DockerRoutes, last routing.DockerRouteEvidence, direct change) {
	l.t.Helper()
	ctx := l.t.Context()
	for _, path := range []routing.IngressPath{routing.DirectEdge, routing.CloudflareTunnel} {
		reserved := newChange(12, adminHost, path, direct.backend.Endpoints[0].Host)
		reserved.claim.Organization, reserved.claim.Route = runtime.ID{}, runtime.ID{}
		got, err := entry.Apply(ctx, reserved, reserved.spec, routing.DockerRouteEvidence{}, runtime.VerifiedEnvelope{})
		if !errors.Is(err, errcode.ROUTE001) || got != (routing.DockerRouteEvidence{}) {
			l.t.Fatalf("관리 호스트 예약 거부 실패: 경로=%s, 증거=%+v, 오류=%v", path, got, err)
		}
	}
	unready := l.container("unready", publicNet, testkit.OCIImage, []string{"sleep", "90"}, nil)
	spec := direct.spec
	spec.Resource.Generation++
	spec.Resource.Fence++
	candidate := makeChange(spec, l.ip(unready))
	intent := runtime.RouteIntent{Resource: spec.Resource, Hostname: spec.Host, Backends: direct.backend.Endpoints}
	if got, err := entry.Apply(ctx, candidate, spec, last, candidate.envelope(l.t, intent)); !errors.Is(err, errcode.ROUTE002) || got != last {
		l.t.Fatalf("승인 백엔드 불일치 응답=%+v, 오류=%v", got, err)
	}
	intent.Backends = candidate.backend.Endpoints
	got, err := entry.Apply(ctx, candidate, spec, last, candidate.envelope(l.t, intent))
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, traefik.ErrRollback) || got != last {
		l.t.Fatalf("이전 정상 상태 복구 실패: 증거=%+v, 오류=%v", got, err)
	}
}

func privateAccessEvidence(t *testing.T) routing.AccessEvidence {
	t.Helper()
	config := routing.AccessConfig{Profile: routing.AccessTailscale, OriginHost: adminHost}
	access, err := routing.CheckAccess(config, netip.MustParseAddrPort("100.64.0.7:443"), netip.MustParseAddrPort("127.0.0.1:7400"))
	check(t, err)
	if access.Ingress != routing.Tailnet || access.PublicExposure || len(access.PublicManagementPorts) != 0 ||
		access.ManagementOrigin != "https://"+adminHost || access.ManagementTLSTermination != "tailscale" {
		t.Fatalf("사설 관리 증거=%+v", access)
	}
	return access
}

type txtRecords map[string][]string

func (r txtRecords) LookupTXT(_ context.Context, name string) ([]string, error) {
	return r[name], nil
}

func proveTXT(t *testing.T, spec routing.RouteSpec) routing.HostClaim {
	t.Helper()
	now := time.Now()
	challenge, err := routing.IssueDNSChallenge(spec, now.Add(routing.DefaultChallengeTTL))
	check(t, err)
	name, value := challenge.Record()
	authority := txtRecords{name + ".": {value}}
	public := txtRecords{}
	if _, err := challenge.Verify(t.Context(), routing.ObserveTXT(authority, public), now); !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("독립 재귀 조회에 없는 TXT가 승인됨: %v", err)
	}
	public[name+"."] = []string{value}
	claim, err := challenge.Verify(t.Context(), routing.ObserveTXT(authority, public), now)
	check(t, err)
	t.Logf("권한·재귀 TXT 양쪽에서 %s의 소유 증명 확인", name)
	return claim
}
