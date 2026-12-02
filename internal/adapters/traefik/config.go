// Package traefik applies typed HTTP routes through the local File provider.
package traefik

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	RevisionHeader = "X-Codename-Route-Revision"
	routeError     = "E-ROUTE-002"
	maxBackends    = 128
)

var (
	dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	tailnet  = netip.MustParsePrefix("100.64.0.0/10")
	metadata = netip.MustParseAddr("100.100.100.200")
)

func validRef(ref runtime.ResourceRef) bool {
	return ref.ID != (runtime.ID{}) && ref.Generation > 0 && ref.Fence > 0
}

func validHost(host runtime.ApprovedHostname) bool {
	name := string(host)
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func backendURL(endpoint runtime.ApprovedEndpoint) string {
	ip, err := netip.ParseAddr(endpoint.Host)
	if err != nil || endpoint.Port == 0 || ip.Zone() != "" || ip.Is4In6() || ip == metadata {
		return ""
	}
	if !ip.IsPrivate() && !tailnet.Contains(ip) {
		return ""
	}
	return "http://" + net.JoinHostPort(ip.String(), strconv.Itoa(int(endpoint.Port)))
}

func (r *Renderer) Validate(intent runtime.RouteIntent, caps runtime.CapabilitySet) runtime.Diagnostics {
	switch {
	case caps.Runtime != work.RuntimeDocker:
		return invalid("runtime")
	case !validRef(intent.Resource):
		return invalid("resource")
	case !validHost(intent.Hostname):
		return invalid("hostname")
	case len(intent.Backends) == 0 || len(intent.Backends) > maxBackends:
		return invalid("backends")
	}
	if _, reserved := r.reserved[intent.Hostname]; reserved {
		return invalid("hostname")
	}
	seen := make(map[string]bool, len(intent.Backends))
	for _, endpoint := range intent.Backends {
		url := backendURL(endpoint)
		if url == "" || seen[url] {
			return invalid("backends")
		}
		seen[url] = true
	}
	return nil
}

func invalid(field string) runtime.Diagnostics {
	return runtime.Diagnostics{{Code: routeError, Field: field}}
}

type document struct {
	HTTP httpConfig `json:"http"`
}

type httpConfig struct {
	Routers     map[string]router     `json:"routers"`
	Services    map[string]service    `json:"services"`
	Middlewares map[string]middleware `json:"middlewares"`
}

type router struct {
	Rule        string   `json:"rule"`
	Service     string   `json:"service"`
	Middlewares []string `json:"middlewares"`
}

type service struct {
	LoadBalancer loadBalancer `json:"loadBalancer"`
}

type loadBalancer struct {
	Servers     []server    `json:"servers"`
	HealthCheck healthCheck `json:"healthCheck"`
}

type server struct {
	URL string `json:"url"`
}

type healthCheck struct {
	Path            string `json:"path"`
	Interval        string `json:"interval"`
	Timeout         string `json:"timeout"`
	FollowRedirects bool   `json:"followRedirects"`
}

type middleware struct {
	Headers responseHeaders `json:"headers"`
}

type responseHeaders struct {
	CustomResponseHeaders map[string]string `json:"customResponseHeaders"`
}

func (r *Renderer) render(intent runtime.RouteIntent) (routeConfig, error) {
	if diagnostics := r.Validate(intent, runtime.CapabilitySet{Runtime: work.RuntimeDocker}); len(diagnostics) != 0 {
		return routeConfig{}, fmt.Errorf("%w: invalid %s", ErrRoute, diagnostics[0].Field)
	}

	balancer := loadBalancer{
		Servers:     make([]server, 0, len(intent.Backends)),
		HealthCheck: healthCheck{Path: "/", Interval: "5s", Timeout: "2s"},
	}
	for _, endpoint := range intent.Backends {
		balancer.Servers = append(balancer.Servers, server{URL: backendURL(endpoint)})
	}

	seed, err := json.Marshal(intent)
	if err != nil {
		return routeConfig{}, err
	}
	digest := sha256.Sum256(seed)
	revision := hex.EncodeToString(digest[:])
	name := routeName(intent.Resource)
	// Rule syntax is interpolated only after the hostname has passed the DNS label check.
	config := document{HTTP: httpConfig{
		Routers:     map[string]router{name: {Rule: "Host(`" + string(intent.Hostname) + "`)", Service: name, Middlewares: []string{name}}},
		Services:    map[string]service{name: {LoadBalancer: balancer}},
		Middlewares: map[string]middleware{name: {Headers: responseHeaders{CustomResponseHeaders: map[string]string{RevisionHeader: revision}}}},
	}}
	body, err := json.Marshal(config)
	if err != nil {
		return routeConfig{}, err
	}
	return routeConfig{
		Handle:   runtime.PreparedRoute{Resource: intent.Resource, Digest: sha256.Sum256(body)},
		Hostname: intent.Hostname, Revision: revision, Document: body,
	}, nil
}
