package routing

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type authorityStub struct {
	claim   HostClaim
	backend BackendBinding
	err     error
}

func (a authorityStub) HostClaim(context.Context, runtime.ApprovedHostname) (HostClaim, error) {
	return a.claim, a.err
}

func (a authorityStub) Backend(context.Context, RouteSpec) (BackendBinding, error) {
	return a.backend, nil
}

func routeFixture(now time.Time) (RouteSpec, authorityStub) {
	spec := RouteSpec{
		Scope: Scope{
			Installation: runtime.ID{1}, Organization: runtime.ID{2}, Environment: runtime.ID{3},
			Application: runtime.ID{4}, Target: runtime.TargetRef{Kind: work.RuntimeDocker, TargetID: runtime.ID{5}, AgentID: runtime.ID{6}},
		},
		Resource: runtime.ResourceRef{ID: runtime.ID{7}, Generation: 2, Fence: 3},
		Host:     "app.example.test", Path: DirectEdge, Service: "web", Port: "http",
	}
	return spec, authorityStub{
		claim: HostClaim{Host: spec.Host, Installation: spec.Installation, Organization: spec.Organization,
			Route: spec.Resource.ID, VerifiedUntil: now.Add(time.Minute)},
		backend: BackendBinding{
			Scope: spec.Scope, Resource: spec.Resource, Service: spec.Service, Port: spec.Port, Path: spec.Path,
			ServicePort: 8080, Endpoints: []runtime.ApprovedEndpoint{{Host: "10.1.2.3", Port: 8080}},
			Capabilities: runtime.CapabilitySet{Runtime: spec.Target.Kind},
		},
	}
}

func TestHostname(t *testing.T) {
	for _, host := range []string{"app.example.test", "xn--caf-dma.example", "a." + strings.Repeat("x", 63)} {
		if !validHost(runtime.ApprovedHostname(host)) {
			t.Errorf("정규 호스트 거부: %q", host)
		}
	}
	for _, host := range []string{
		"app", "127.0.0.1", "::1", "*.test", "APP.example.test", "app.example.test.", "café.example",
		"a..test", "a_b.test", "-bad.test", "ab--bad.test", "app.test`)", "a." + strings.Repeat("x", 64),
	} {
		if validHost(runtime.ApprovedHostname(host)) {
			t.Errorf("잘못된 호스트 수락: %q", host)
		}
	}
}

func TestRouteAuthority(t *testing.T) {
	now := time.Now()
	spec, auth := routeFixture(now)
	tests := []struct {
		name   string
		change func(*authorityStub)
		code   error
	}{
		{"management", func(a *authorityStub) { a.claim.Route = runtime.ID{} }, errcode.ROUTE001},
		{"foreign", func(a *authorityStub) { a.claim.Organization = runtime.ID{99} }, errcode.ROUTE001},
		{"expired", func(a *authorityStub) { a.claim.VerifiedUntil = now }, errcode.ROUTE002},
		{"lookup failed", func(a *authorityStub) { a.err = errors.New("lookup failed") }, errcode.ROUTE001},
		{"old generation", func(a *authorityStub) { a.backend.Resource.Generation-- }, errcode.ROUTE002},
		{"wrong fence", func(a *authorityStub) { a.backend.Resource.Fence++ }, errcode.ROUTE002},
		{"foreign namespace", func(a *authorityStub) { a.backend.Namespace = "other" }, errcode.ROUTE002},
		{"foreign application", func(a *authorityStub) { a.backend.Application = runtime.ID{98} }, errcode.ROUTE002},
		{"wrong port", func(a *authorityStub) { a.backend.Port = "management" }, errcode.ROUTE002},
		{"wrong ingress", func(a *authorityStub) { a.backend.Path = CloudflareTunnel }, errcode.ROUTE002},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			changed := auth
			tc.change(&changed)
			if _, err := Authorize(t.Context(), changed, spec, now); !errors.Is(err, tc.code) {
				t.Fatalf("오류=%v, 기대=%v", err, tc.code)
			}
		})
	}
}

func TestCertificateOwners(t *testing.T) {
	now := time.Now()
	spec, auth := routeFixture(now)
	testOwner(t, spec, auth, now, TraefikACME)
	spec.Path, auth.backend.Path = CloudflareTunnel, CloudflareTunnel
	testOwner(t, spec, auth, now, Cloudflare)
	spec.Path, auth.backend.Path = Tailnet, Tailnet
	if _, err := Authorize(t.Context(), auth, spec, now); !errors.Is(err, runtime.ErrUnsupported) {
		t.Fatalf("tailnet 앱 경로 오류=%v", err)
	}
	testKubernetesTLS(t, now)
}

func testOwner(t *testing.T, spec RouteSpec, auth authorityStub, now time.Time, owner CertificateOwner) {
	t.Helper()
	plan, err := Authorize(t.Context(), auth, spec, now)
	if err != nil || plan.Certificate() != owner || plan.Ingress() != spec.Path {
		t.Fatalf("TLS 소유=%q, 진입=%q, 오류=%v", plan.Certificate(), plan.Ingress(), err)
	}
	intent, err := plan.DockerIntent()
	if err != nil || len(intent.Backends) != 1 || intent.Backends[0] != auth.backend.Endpoints[0] {
		t.Fatalf("Docker 의도=%+v, 오류=%v", intent, err)
	}
	intent.Backends[0].Port++
	auth.backend.Endpoints[0].Port++
	again, err := plan.DockerIntent()
	if err != nil || again.Backends[0].Port != 8080 {
		t.Fatalf("변경된 승인 계획=%+v, 오류=%v", again, err)
	}
	auth.backend.Endpoints[0].Port--
}

func testKubernetesTLS(t *testing.T, now time.Time) {
	t.Helper()
	spec, auth := routeFixture(now)
	spec.Namespace = "application"
	spec.Target.Kind = work.RuntimeKubernetes
	auth.backend.Scope = spec.Scope
	auth.backend.Capabilities = runtime.CapabilitySet{Runtime: spec.Target.Kind, RoutingProfile: runtime.ProfileGateway}
	auth.backend.TLS = KubernetesTLS{
		Host: spec.Host, Namespace: spec.Namespace, Issuer: "operator-ca", Secret: "app-tls", ExpiresAt: now.Add(time.Hour),
	}
	for _, profile := range []string{runtime.ProfileGateway, runtime.ProfileIngress} {
		auth.backend.Capabilities.RoutingProfile = profile
		plan, err := Authorize(t.Context(), auth, spec, now)
		if err != nil || plan.Certificate() != CertManager {
			t.Fatalf("%s 인증서 소유=%q, 오류=%v", profile, plan.Certificate(), err)
		}
		action, err := plan.KubernetesAction()
		if err != nil || action.Profile != profile || action.Hostname != spec.Host || action.Ref != spec.Resource || action.Port != 8080 {
			t.Fatalf("Kubernetes 동작=%+v, 오류=%v", action, err)
		}
	}
	testGatewayCertificateNamespace(t, spec, auth, now)
	verified := auth.backend.TLS
	for _, tls := range []KubernetesTLS{
		{}, {Host: spec.Host, Namespace: "other", Issuer: verified.Issuer, Secret: verified.Secret, ExpiresAt: verified.ExpiresAt},
		{Host: "other.test", Namespace: spec.Namespace, Issuer: verified.Issuer, Secret: verified.Secret, ExpiresAt: verified.ExpiresAt},
		{Host: spec.Host, Namespace: spec.Namespace, Issuer: verified.Issuer, Secret: verified.Secret, ExpiresAt: now},
	} {
		auth.backend.TLS = tls
		if _, err := Authorize(t.Context(), auth, spec, now); !errors.Is(err, errcode.ROUTE002) {
			t.Errorf("검증되지 않은 Kubernetes 인증서 수락: %v", err)
		}
	}
}

func testGatewayCertificateNamespace(t *testing.T, spec RouteSpec, auth authorityStub, now time.Time) {
	t.Helper()
	auth.backend.TLS.Namespace = "infrastructure"
	auth.backend.GatewayNamespace = "infrastructure"
	auth.backend.Capabilities.RoutingProfile = runtime.ProfileGateway
	if _, err := Authorize(t.Context(), auth, spec, now); err != nil {
		t.Fatalf("운영자 Gateway 인증서 거부: %v", err)
	}
	auth.backend.Capabilities.RoutingProfile = runtime.ProfileIngress
	if _, err := Authorize(t.Context(), auth, spec, now); !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("타 네임스페이스 Ingress 인증서 수락: %v", err)
	}
}
