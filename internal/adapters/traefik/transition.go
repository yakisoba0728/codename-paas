package traefik

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"slices"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

// OwnedRoutes lists only this target's bound records. Observe checks the live provider state.
func (r *Renderer) OwnedRoutes(ctx context.Context) ([]runtime.ResourceRef, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	refs, err := r.routeFiles(stageDir, ".json")
	if err != nil {
		return nil, err
	}
	var owned []runtime.ResourceRef
	for _, ref := range refs {
		known, err := r.known(ref)
		if err == nil && !known.Removed && known.Group != (runtime.ID{}) {
			owned = append(owned, known.Handle.Resource)
		}
	}
	return owned, nil
}

// transitionBackends runs under the publication lock.
func (r *Renderer) transitionBackends(ctx context.Context, known confirmedRoute) error {
	if r.loadedBackends == nil || r.recoveryRequired || known.Removed || known.Group == (runtime.ID{}) ||
		r.owners[known.Hostname] != known.Handle.Resource.ID {
		return ErrRoute
	}
	var active, approved document
	watched, err := r.readRegular(activePath(known.Handle.Resource))
	if err != nil || json.Unmarshal(watched, &active) != nil || json.Unmarshal(known.Document, &approved) != nil ||
		!reflect.DeepEqual(active.HTTP.Routers, approved.HTTP.Routers) || len(active.HTTP.Services) != 1 {
		return ErrRoute
	}
	name := routeName(known.Handle.Resource)
	serviceName := approved.HTTP.Routers[name].Service
	if _, exists := active.HTTP.Services[serviceName]; !exists {
		return ErrRoute
	}
	configured := make(map[string]bool, len(known.Backends))
	for _, backend := range known.Backends {
		configured[backendURL(backend)] = true
	}
	ready := make(map[string]bool)
	for _, backend := range active.HTTP.Services[serviceName].LoadBalancer.Servers {
		if !configured[backend.URL] || ready[backend.URL] {
			return ErrRoute
		}
		ready[backend.URL] = true
	}
	loaded, err := r.loadedBackends(ctx, known.Handle.Resource, known.Hostname, known.Revision)
	slices.Sort(loaded)
	if err != nil || !slices.Equal(loaded, slices.Sorted(maps.Keys(ready))) {
		return ErrRoute
	}
	return nil
}
