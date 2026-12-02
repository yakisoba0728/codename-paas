package traefik

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

var (
	ErrRoute       = errors.New(routeError)
	ErrRollback    = errors.New("last known route restoration failed")
	entryPointName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,62}$`)
)

const defaultProbeTimeout = 10 * time.Second

type ProbeResponse struct {
	StatusCode int
	Revision   string
}

// Probe requests the approved host on this edge using the configured transport.
type Probe func(context.Context, runtime.ApprovedHostname) (ProbeResponse, error)

type Options struct {
	EntryPoint    string
	ReservedHosts []runtime.ApprovedHostname
	ProbeTimeout  time.Duration
}

type Renderer struct {
	root             *os.Root
	entryPoint       string
	probe            Probe
	probeTimeout     time.Duration
	reserved         map[runtime.ApprovedHostname]struct{}
	owners           map[runtime.ApprovedHostname]runtime.ID
	recoveryRequired bool
	mu               sync.Mutex
}

var _ runtime.RouteRenderer = (*Renderer)(nil)

// New opens an agent-owned directory. Traefik watches its dynamic subdirectory.
func New(ctx context.Context, directory string, probe Probe, options Options) (*Renderer, error) {
	if !entryPointName.MatchString(options.EntryPoint) || options.EntryPoint == "traefik" {
		return nil, fmt.Errorf("%w: invalid application entry point", ErrRoute)
	}
	if probe == nil || options.ProbeTimeout < 0 {
		return nil, fmt.Errorf("%w: invalid probe configuration", ErrRoute)
	}
	if options.ProbeTimeout == 0 {
		options.ProbeTimeout = defaultProbeTimeout
	}
	reserved := make(map[runtime.ApprovedHostname]struct{}, len(options.ReservedHosts))
	for _, host := range options.ReservedHosts {
		if !validHost(host) {
			return nil, fmt.Errorf("%w: invalid reserved hostname", ErrRoute)
		}
		reserved[host] = struct{}{}
	}
	root, err := openStore(directory)
	if err != nil {
		return nil, err
	}
	renderer := &Renderer{
		root: root, entryPoint: options.EntryPoint, probe: probe, probeTimeout: options.ProbeTimeout, reserved: reserved,
		owners: make(map[runtime.ApprovedHostname]runtime.ID),
	}
	if err := renderer.recoverRoutes(ctx); err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return renderer, nil
}

func (r *Renderer) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.root.Close()
}

func (r *Renderer) Prepare(ctx context.Context, last runtime.LastKnownRoute, intent runtime.RouteIntent) (runtime.PreparedRoute, error) {
	config, err := r.render(intent)
	if err != nil {
		return runtime.PreparedRoute{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return runtime.PreparedRoute{}, err
	}
	known, err := r.known(intent.Resource)
	if err != nil {
		return runtime.PreparedRoute{}, err
	}
	want := runtime.LastKnownRoute{Resource: known.Handle.Resource, Digest: known.Handle.Digest}
	if last != want {
		return runtime.PreparedRoute{}, fmt.Errorf("%w: last known route changed", ErrRoute)
	}
	if err := r.checkHost(config); err != nil {
		return runtime.PreparedRoute{}, err
	}
	if known.Handle == config.Handle {
		return config.Handle, nil
	}
	if err := r.writeAtomic(stagedPath(intent.Resource), config.Document, 0o644); err != nil {
		return runtime.PreparedRoute{}, err
	}
	return config.Handle, nil
}

// The verifier supplies route inputs bound to the signed work.
type routeAction interface {
	RouteIntent() runtime.RouteIntent
}

func (r *Renderer) boundConfig(envelope runtime.VerifiedEnvelope, prepared runtime.PreparedRoute) (routeConfig, error) {
	action := envelope.Action()
	intentAction, ok := action.(routeAction)
	if !ok || action.Kind() != work.ActionApplyRoute || envelope.Target().Kind != work.RuntimeDocker ||
		action.Resource() != prepared.Resource {
		return routeConfig{}, fmt.Errorf("%w: invalid verified route action", ErrRoute)
	}
	config, err := r.render(intentAction.RouteIntent())
	if err != nil {
		return routeConfig{}, err
	}
	if config.Handle != prepared {
		return routeConfig{}, fmt.Errorf("%w: candidate differs from verified intent", ErrRoute)
	}
	return config, nil
}

func (r *Renderer) Apply(ctx context.Context, envelope runtime.VerifiedEnvelope, prepared runtime.PreparedRoute) (runtime.RouteReceipt, error) {
	config, err := r.boundConfig(envelope, prepared)
	if err != nil {
		return runtime.RouteReceipt{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return runtime.RouteReceipt{}, err
	}
	if r.recoveryRequired {
		return runtime.RouteReceipt{}, ErrRollback
	}
	known, err := r.known(prepared.Resource)
	if err != nil {
		return runtime.RouteReceipt{}, err
	}
	if known.Handle == prepared {
		return known.Receipt, nil
	}
	if err := r.publish(config, known.Handle.Resource); err != nil {
		return runtime.RouteReceipt{}, err
	}

	receipt := runtime.RouteReceipt{Resource: prepared.Resource, AppliedAt: time.Now().UTC()}
	if err := r.confirmAndRemember(ctx, config, receipt); err != nil {
		if restoreErr := r.restore(ctx, config, known); restoreErr != nil {
			r.recoveryRequired = true
			return receipt, errors.Join(err, ErrRollback, restoreErr)
		}
		return receipt, err
	}
	delete(r.owners, known.Hostname)
	r.owners[config.Hostname] = config.Handle.Resource.ID
	return receipt, r.syncDir(stageDir)
}

func (r *Renderer) checkHost(config routeConfig) error {
	if owner, ok := r.owners[config.Hostname]; ok && owner != config.Handle.Resource.ID {
		return fmt.Errorf("%w: hostname already assigned", ErrRoute)
	}
	return nil
}

func (r *Renderer) publish(config routeConfig, prior runtime.ResourceRef) error {
	if err := r.checkHost(config); err != nil {
		return err
	}
	ref := config.Handle.Resource
	if ref.Generation < prior.Generation || ref.Fence < prior.Fence || ref == prior {
		return fmt.Errorf("%w: stale route version", ErrRoute)
	}
	path := stagedPath(ref)
	data, err := r.readRegular(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(data, config.Document) {
		return fmt.Errorf("%w: staged contents changed", ErrRoute)
	}
	return r.root.Rename(path, activePath(ref))
}

func (r *Renderer) confirmAndRemember(ctx context.Context, config routeConfig, receipt runtime.RouteReceipt) error {
	if err := r.syncDir(watchDir); err != nil {
		return err
	}
	if _, err := r.waitForRoute(ctx, config.Hostname, config.Revision); err != nil {
		return err
	}
	return r.remember(config, receipt)
}

func (r *Renderer) restore(ctx context.Context, candidate routeConfig, prior confirmedRoute) error {
	path := activePath(candidate.Handle.Resource)
	host, revision := prior.Hostname, prior.Revision
	var err error
	if prior.Document == nil {
		err = r.root.Remove(path)
		host = candidate.Hostname
	} else {
		err = r.writeAtomic(path, prior.Document, 0o644)
	}
	if err != nil {
		return fmt.Errorf("restore last known route: %w", err)
	}
	// Cancellation ends the candidate check, but must leave time to verify the restored route.
	syncErr := r.syncDir(watchDir)
	_, probeErr := r.waitForRoute(context.WithoutCancel(ctx), host, revision)
	return errors.Join(syncErr, probeErr)
}

func (r *Renderer) Observe(ctx context.Context, ref runtime.ResourceRef) (runtime.RouteObservation, error) {
	observation := runtime.RouteObservation{Resource: ref}
	if !validRef(ref) {
		return observation, fmt.Errorf("%w: invalid route resource", ErrRoute)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	known, err := r.known(ref)
	if err != nil {
		return observation, err
	}
	if known.Handle.Resource != ref {
		return observation, nil
	}
	observation.ReadyAt, err = r.waitForRoute(ctx, known.Hostname, known.Revision)
	return observation, err
}

func (r *Renderer) waitForRoute(ctx context.Context, host runtime.ApprovedHostname, revision string) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, r.probeTimeout)
	defer cancel()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		response, err := r.probe(ctx, host)
		if err == nil && ctx.Err() == nil && matches(response, revision) {
			return time.Now().UTC(), nil
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return time.Time{}, fmt.Errorf("%w: route probe: %w", ErrRoute, ctx.Err())
}

func matches(response ProbeResponse, revision string) bool {
	if response.Revision != revision {
		return false
	}
	if revision == "" {
		return response.StatusCode == 404
	}
	return response.StatusCode >= 200 && response.StatusCode < 400
}
