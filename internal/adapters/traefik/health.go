package traefik

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
)

const (
	healthCycle = 3 * time.Second
	probeBudget = 2 * time.Second
)

type BackendProbe func(context.Context, runtime.ApprovedEndpoint, string) (int, error)

func validHealth(health runtime.BackendHealth) bool {
	if health == (runtime.BackendHealth{}) {
		return true
	}
	if health.Kind != 0 && health.Kind != runtime.ProbeHTTP ||
		health.Timeout < 0 || health.Timeout > probeBudget ||
		health.Interval < 0 || health.Interval > healthCycle {
		return false
	}
	if health.IsWeak() {
		return (health.Path == "" || health.Path == "/") &&
			(health.SuccessMin == 0 || health.SuccessMin == 200) && (health.SuccessMax == 0 || health.SuccessMax == 499)
	}
	return validate.HTTPProbePath(health.Path) &&
		(health.SuccessMin == 0 || health.SuccessMin == 200) && (health.SuccessMax == 0 || health.SuccessMax == 399)
}

func backendProbe(ctx context.Context, endpoint runtime.ApprovedEndpoint, path string) (int, error) {
	ip, err := netip.ParseAddr(endpoint.Host)
	if err != nil {
		return 0, ErrRoute
	}
	return probe.PrivateHTTP(ctx, netip.AddrPortFrom(ip, endpoint.Port), path)
}

func (r *Renderer) healthy(ctx context.Context, endpoint runtime.ApprovedEndpoint) bool {
	health := endpoint.Health
	if backendURL(endpoint) == "" || !validHealth(health) {
		return false
	}
	timeout := health.Timeout
	if timeout == 0 {
		timeout = probeBudget
	}
	path := health.Path
	limit := 400
	if health.IsWeak() {
		path = "/"
		limit = 500
	}
	if health.Port != 0 {
		endpoint.Port = health.Port
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	status, err := r.backendProbe(ctx, endpoint, path)
	return err == nil && status >= 200 && status < limit
}

type healthSample struct {
	next  time.Time
	ready bool
}

func (r *Renderer) project(ctx context.Context, config routeConfig) ([]byte, error) {
	return r.projectWithHealth(ctx, config, nil)
}

func (r *Renderer) projectWithHealth(ctx context.Context, config routeConfig, samples []healthSample) ([]byte, error) {
	var rendered document
	if err := json.Unmarshal(config.Document, &rendered); err != nil {
		return nil, err
	}
	routerName := routeName(config.Handle.Resource)
	router, ok := rendered.HTTP.Routers[routerName]
	if !ok {
		return nil, ErrRoute
	}
	name := routerName + "-" + config.Revision
	backend := rendered.HTTP.Services[router.Service]
	if router.Service != name {
		delete(rendered.HTTP.Services, router.Service)
		rendered.HTTP.Services[name] = backend
		router.Service = name
		rendered.HTTP.Routers[routerName] = router
	}
	if len(config.Backends) == 0 {
		return json.Marshal(rendered)
	}
	approved := backend.LoadBalancer.Servers
	if len(approved) != len(config.Backends) || len(approved) > maxBackends {
		return nil, ErrRoute
	}
	for i, endpoint := range config.Backends {
		if backendURL(endpoint) != approved[i].URL {
			return nil, ErrRoute
		}
	}
	healthy := r.checkBackends(ctx, config.Backends, samples)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	servers := make([]server, 0, len(approved))
	for i, entry := range approved {
		if healthy[i] {
			servers = append(servers, entry)
		}
	}
	rendered.HTTP.Services[name] = service{LoadBalancer: loadBalancer{Servers: servers}}
	return json.Marshal(rendered)
}

func (r *Renderer) checkBackends(ctx context.Context, backends []runtime.ApprovedEndpoint, samples []healthSample) []bool {
	var group sync.WaitGroup
	healthy := make([]bool, len(backends))
	now := time.Now()
	for i, endpoint := range backends {
		group.Go(func() {
			if samples != nil && now.Before(samples[i].next) {
				healthy[i] = samples[i].ready
				return
			}
			healthy[i] = r.healthy(ctx, endpoint)
			if samples != nil {
				interval := endpoint.Health.Interval
				if interval == 0 {
					interval = healthCycle
				}
				samples[i] = healthSample{next: now.Add(interval), ready: healthy[i]}
			}
		})
	}
	group.Wait()
	return healthy
}

func (r *Renderer) watchHealth(ctx context.Context) {
	defer close(r.healthDone)
	ticker := time.NewTicker(time.Second)
	samples := make(map[runtime.PreparedRoute][]healthSample)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			samples = r.refreshHealth(ctx, samples)
		}
	}
}

func (r *Renderer) refreshHealth(ctx context.Context, prior map[runtime.PreparedRoute][]healthSample) map[runtime.PreparedRoute][]healthSample {
	// Probe routes outside the publishing lock, then check the confirmed handle
	// again before writing so a stale projection cannot supersede a new route.
	r.mu.Lock()
	routes, err := r.confirmedRoutes()
	r.mu.Unlock()
	if err != nil {
		return prior
	}
	next := make(map[runtime.PreparedRoute][]healthSample, len(routes))
	for _, route := range routes {
		if route.Removed {
			continue
		}
		samples := prior[route.Handle]
		if samples == nil {
			samples = make([]healthSample, len(route.Backends))
		}
		next[route.Handle] = samples
		projected, err := r.projectWithHealth(ctx, route.routeConfig, samples)
		if err == nil {
			r.updateHealth(route, projected)
		}
	}
	return next
}

func (r *Renderer) updateHealth(route confirmedRoute, projected []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ref := route.Handle.Resource
	current, err := r.known(ref)
	if err != nil || current.Handle != route.Handle || r.recoveryRequired {
		return
	}
	path := activePath(ref)
	old, err := r.readRegular(path)
	if bytes.Equal(old, projected) || (err != nil && !errors.Is(err, fs.ErrNotExist)) {
		return
	}
	if r.writeAtomic(path, projected, 0o644) == nil {
		_ = r.syncDir(watchDir)
	}
}
