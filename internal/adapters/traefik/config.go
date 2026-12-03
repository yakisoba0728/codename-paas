// Package traefik applies typed HTTP routes through the local File provider.
package traefik

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	RevisionHeader = "X-Codename-Route-Revision"
	routeError     = "E-ROUTE-002"
	maxBackends    = 128
)

func validHost(host runtime.ApprovedHostname) bool {
	return validate.ApplicationHostname(string(host))
}

func backendURL(endpoint runtime.ApprovedEndpoint) string {
	ip, err := netip.ParseAddr(endpoint.Host)
	if err != nil || endpoint.Port == 0 || !validate.PrivateBackendIP(ip) {
		return ""
	}
	return "http://" + net.JoinHostPort(ip.String(), strconv.Itoa(int(endpoint.Port)))
}

func (r *Renderer) Validate(intent runtime.RouteIntent, caps runtime.CapabilitySet) runtime.Diagnostics {
	switch {
	case caps.Runtime != work.RuntimeDocker:
		return invalid("runtime")
	case !runtime.ValidResource(intent.Resource):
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
		if url == "" || seen[url] || !validHealth(endpoint.Health) {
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
	EntryPoints []string   `json:"entryPoints"`
	Rule        string     `json:"rule"`
	Service     string     `json:"service"`
	Middlewares []string   `json:"middlewares"`
	TLS         *routerTLS `json:"tls,omitempty"`
}

type routerTLS struct {
	CertResolver string `json:"certResolver"`
}

type service struct {
	LoadBalancer loadBalancer `json:"loadBalancer"`
}

type loadBalancer struct {
	Servers []server `json:"servers"`
}

type server struct {
	URL string `json:"url"`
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

	balancer := loadBalancer{Servers: make([]server, 0, len(intent.Backends))}
	for _, endpoint := range intent.Backends {
		balancer.Servers = append(balancer.Servers, server{URL: backendURL(endpoint)})
	}

	revision, err := routeRevision(intent)
	if err != nil {
		return routeConfig{}, err
	}
	name := routeName(intent.Resource)
	// Rule syntax is interpolated only after the hostname has passed the DNS label check.
	route := router{
		EntryPoints: []string{r.entryPoint}, Rule: "Host(`" + string(intent.Hostname) + "`)",
		Service: name, Middlewares: []string{name},
	}
	if r.acmeResolver != "" {
		route.TLS = &routerTLS{CertResolver: r.acmeResolver}
	}
	config := document{HTTP: httpConfig{
		Routers:     map[string]router{name: route},
		Services:    map[string]service{name: {LoadBalancer: balancer}},
		Middlewares: map[string]middleware{name: {Headers: responseHeaders{CustomResponseHeaders: map[string]string{RevisionHeader: revision}}}},
	}}
	body, err := json.Marshal(config)
	if err != nil {
		return routeConfig{}, err
	}
	return routeConfig{
		Handle:   runtime.PreparedRoute{Resource: intent.Resource, Digest: sha256.Sum256(body)},
		Hostname: intent.Hostname, Revision: revision, Document: body, Backends: intent.Backends,
	}, nil
}

func routeRevision(intent runtime.RouteIntent) (string, error) {
	seed, err := json.Marshal(intent)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(seed)
	return hex.EncodeToString(digest[:]), nil
}
