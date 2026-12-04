package traefik

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

const (
	watchDir    = "dynamic"
	stageDir    = "stage"
	maxFileSize = 64 * 1024
)

type routeConfig struct {
	Handle       runtime.PreparedRoute
	Hostname     runtime.ApprovedHostname
	Revision     string
	Document     json.RawMessage
	Backends     []runtime.ApprovedEndpoint `json:",omitempty"`
	Group        runtime.ID                 `json:",omitzero"`
	Installation runtime.ID                 `json:",omitzero"`
	Organization runtime.ID                 `json:",omitzero"`
	Target       runtime.ID                 `json:",omitzero"`
}

type confirmedRoute struct {
	routeConfig
	Receipt runtime.RouteReceipt
	Removed bool `json:",omitempty"`
}

func routeName(ref runtime.ResourceRef) string {
	return "route-" + ref.ID.String()
}

func stagedPath(ref runtime.ResourceRef) string {
	return stageDir + "/" + routeName(ref) + ".yml"
}

func activePath(ref runtime.ResourceRef) string {
	return watchDir + "/" + routeName(ref) + ".yml"
}

func knownPath(ref runtime.ResourceRef) string {
	return stageDir + "/" + routeName(ref) + ".json"
}

func openStore(directory string) (*os.Root, error) {
	if !filepath.IsAbs(directory) || directory != filepath.Clean(directory) {
		return nil, fmt.Errorf("%w: invalid route directory", ErrRoute)
	}
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return nil, err
	}
	if directory != resolved {
		return nil, fmt.Errorf("%w: symlink in route directory", ErrRoute)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	if err := initStore(root); err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return root, nil
}

func initStore(root *os.Root) error {
	for _, dir := range []string{".", stageDir, watchDir} {
		mode := fs.FileMode(0o755)
		if dir == stageDir {
			mode = 0o700
		}
		if err := root.Mkdir(dir, mode); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		info, err := root.Lstat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode().Perm() & ^mode != 0 {
			return fmt.Errorf("%w: unsafe route directory %s", ErrRoute, dir)
		}
	}
	return nil
}

func (r *Renderer) readRegular(path string) ([]byte, error) {
	info, err := r.root.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return nil, fmt.Errorf("%w: invalid route file", ErrRoute)
	}
	return r.root.ReadFile(path)
}

func (r *Renderer) known(ref runtime.ResourceRef) (confirmedRoute, error) {
	data, err := r.readRegular(knownPath(ref))
	if errors.Is(err, fs.ErrNotExist) {
		return confirmedRoute{}, nil
	}
	if err != nil {
		return confirmedRoute{}, err
	}
	var route confirmedRoute
	if err := json.Unmarshal(data, &route); err != nil {
		return confirmedRoute{}, err
	}
	if !runtime.ValidResource(route.Handle.Resource) || route.Handle.Resource.ID != ref.ID ||
		route.Receipt.Resource != route.Handle.Resource || route.Receipt.AppliedAt.IsZero() ||
		route.Handle.Digest != sha256.Sum256(route.Document) || !validHost(route.Hostname) ||
		(route.Removed && (route.Revision != "" || len(route.Backends) != 0)) || (!route.Removed && route.Revision == "") {
		return confirmedRoute{}, fmt.Errorf("%w: invalid last known route", ErrRoute)
	}
	if len(route.Backends) != 0 {
		revision, err := routeRevision(route.intent())
		if err != nil || revision != route.Revision {
			return confirmedRoute{}, fmt.Errorf("%w: invalid confirmed backend inputs", ErrRoute)
		}
	}
	if route.Group != (runtime.ID{}) {
		_, err := workcodec.RouteTransitionDigest(workcodec.RouteTransition(route.intent()))
		if err != nil || route.Installation != r.installation || route.Target != r.target.TargetID ||
			route.Organization == (runtime.ID{}) || route.Removed {
			return confirmedRoute{}, fmt.Errorf("%w: invalid route ownership or binding", ErrRoute)
		}
	}
	return route, nil
}

func (r routeConfig) intent() runtime.RouteIntent {
	return runtime.RouteIntent{Resource: r.Handle.Resource, Group: r.Group, Hostname: r.Hostname, Backends: r.Backends}
}

func (r *Renderer) writeAtomic(target string, data []byte, mode fs.FileMode) error {
	path := stageDir + "/.route-" + rand.Text()
	file, err := r.root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}

	writeErr := writeAndSync(file, data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return errors.Join(err, r.root.Remove(path))
	}
	if err := r.root.Rename(path, target); err != nil {
		return errors.Join(err, r.root.Remove(path))
	}
	return nil
}

func writeAndSync(file *os.File, data []byte) error {
	if _, err := file.Write(data); err != nil {
		return err
	}
	return file.Sync()
}

func (r *Renderer) syncDir(path string) error {
	dir, err := r.root.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func (r *Renderer) remember(config routeConfig, receipt runtime.RouteReceipt) error {
	return r.writeConfirmed(confirmedRoute{routeConfig: config, Receipt: receipt})
}

func (r *Renderer) writeConfirmed(route confirmedRoute) error {
	data, err := json.Marshal(route)
	if err != nil {
		return err
	}
	return r.writeAtomic(knownPath(route.Receipt.Resource), data, 0o600)
}
