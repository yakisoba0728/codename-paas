package traefik

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"strings"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func (r *Renderer) recoverRoutes(ctx context.Context) error {
	confirmed, err := r.confirmedRoutes()
	if err != nil {
		return err
	}
	active, err := r.routeFiles(watchDir, ".yml")
	if err != nil {
		return err
	}
	// A crash can leave a watched file ahead of the confirmed state, or without one.
	for _, ref := range active {
		if _, ok := confirmed[ref.ID]; !ok {
			if err := r.root.Remove(activePath(ref)); err != nil {
				return err
			}
		}
	}
	for _, route := range confirmed {
		if err := r.recoverRoute(ctx, route); err != nil {
			return err
		}
	}
	if len(active) == 0 && len(confirmed) == 0 {
		return nil
	}
	return r.syncDir(watchDir)
}

func (r *Renderer) recoverRoute(ctx context.Context, route confirmedRoute) error {
	path := activePath(route.Handle.Resource)
	if route.Removed {
		return r.removeActive(route.Handle.Resource)
	}
	watched, err := r.readRegular(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	projected, err := r.project(ctx, route.routeConfig)
	if err != nil {
		return err
	}
	if bytes.Equal(watched, projected) {
		return nil
	}
	// Observing the recovered route is independent of restoring its approved configuration.
	return r.writeAtomic(path, projected, 0o644)
}

func (r *Renderer) confirmedRoutes() (map[runtime.ID]confirmedRoute, error) {
	refs, err := r.routeFiles(stageDir, ".json")
	if err != nil {
		return nil, err
	}
	confirmed := make(map[runtime.ID]confirmedRoute, len(refs))
	for _, ref := range refs {
		route, err := r.known(ref)
		if err != nil {
			return nil, err
		}
		confirmed[ref.ID] = route
		if !route.Removed {
			if err := r.checkHost(route.routeConfig); err != nil {
				return nil, err
			}
			r.owners[route.Hostname] = ref.ID
		}
	}
	return confirmed, nil
}

func (r *Renderer) routeFiles(dir, extension string) ([]runtime.ResourceRef, error) {
	entries, err := fs.ReadDir(r.root.FS(), dir)
	if err != nil {
		return nil, err
	}
	var refs []runtime.ResourceRef
	for _, entry := range entries {
		name, matches := strings.CutPrefix(entry.Name(), "route-")
		if !matches || !strings.HasSuffix(name, extension) {
			continue
		}
		id, err := work.ParseID(strings.TrimSuffix(name, extension))
		if err != nil {
			return nil, err
		}
		refs = append(refs, runtime.ResourceRef{ID: id})
	}
	return refs, nil
}
