package bootstrap

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/providers"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// RoutePathRuntime must wait for the scoped agent or connector's verified result
// before acknowledging preparation or retirement.
type RoutePathRuntime interface {
	Prepare(context.Context, ports.ApprovedStepRef, ports.RouteNetworkWork, providers.Exposure) error
	Probe(context.Context, ports.ApprovedStepRef, ports.RouteNetworkWork, providers.Exposure) error
	Retire(context.Context, ports.ApprovedStepRef, ports.RouteNetworkWork, providers.Exposure) error
}

type RouteNetworkRuntime struct {
	Paths      RoutePathRuntime
	Connector  RouteConnector
	Cloudflare *CloudflareRouteAccess
	// OpenDNS opens the exact approved active account and zone for the duration of this step.
	OpenDNS func(context.Context, ports.ApprovedStepRef, ports.RouteNetworkWork) (cloudflare.DNS, func(), error)
}

func (r RouteNetworkRuntime) withDefaults() RouteNetworkRuntime {
	if r.Cloudflare != nil {
		if r.OpenDNS == nil {
			r.OpenDNS = r.Cloudflare.OpenDNS
		}
		if r.Connector == nil {
			r.Connector = CloudflareRouteConnector{Open: r.Cloudflare.OpenTunnel}
		}
	}
	return r
}

type routeNetworkDispatch struct {
	store        *postgres.Store
	installation work.ID
	runtime      RouteNetworkRuntime
	finalize     RouteFinalizer
}

func (d routeNetworkDispatch) handle(ctx context.Context, key ports.StepKey) (bool, error) {
	completed, err := d.store.ReadyRouteNetworkCompletion(ctx, key)
	if err != nil {
		return true, err
	}
	if completed != nil {
		return true, finalizeCompletedRoute(ctx, d.store, d.finalize, key, *completed)
	}
	approved, err := d.store.RouteNetworkWork(ctx, key)
	if err != nil || approved == nil {
		return approved != nil, err
	}
	if (d.runtime.Paths == nil && !approved.DNSOnly) || d.finalize == nil {
		return true, cpipc.ErrConfig
	}
	return true, d.execute(ctx, key, *approved)
}

func (d routeNetworkDispatch) execute(ctx context.Context, key ports.StepKey, approved ports.RouteNetworkWork) error {
	digest, err := approved.Digest()
	if err != nil {
		return err
	}
	if err := d.store.EnsureStep(ctx, key, digest, ports.ID{}, ports.ID{}); err != nil {
		return err
	}
	fence, err := d.store.Acquire(ctx, key)
	if err != nil {
		return err
	}
	state, err := d.store.ReadRouteNetworkProgress(ctx, fence, approved)
	if err != nil {
		return err
	}
	bounded, cancel := context.WithDeadline(ctx, fence.ExpiresAt)
	defer cancel()
	next, effectErr := d.advance(d.withProviderSend(bounded, fence, approved), ports.ApprovedStepRef{Key: key, Fence: fence}, approved, state)
	if next.Phase == "" {
		return effectErr
	}
	next.Sequence = state.Sequence + 1
	if err := d.store.SaveRouteNetworkProgress(ctx, fence, approved, state, next); err != nil {
		return err
	}
	switch next.Phase {
	case string(providers.ExposureDone):
		return finalizeCompletedRoute(ctx, d.store, d.finalize, key, approved.Completion)
	case string(providers.ExposureHeld), string(providers.ExposureFailed):
		return nil
	default:
		if effectErr != nil {
			return effectErr
		}
		return routeNetworkPending{}
	}
}

func (d routeNetworkDispatch) withProviderSend(ctx context.Context, fence ports.LeaseFence, approved ports.RouteNetworkWork) context.Context {
	var check ports.ProviderSendCheck
	return ports.WithProviderSend(ctx, func(ctx context.Context) (time.Time, error) {
		if check == nil {
			approval, err := d.store.BeginRouteProviderAttempt(ctx, fence, approved)
			if err != nil {
				return time.Time{}, err
			}
			check = approval
		}
		return check(ctx)
	})
}

type routeNetworkPending struct{}

func (routeNetworkPending) Error() string             { return "route network transition pending" }
func (routeNetworkPending) RetryAfter() time.Duration { return 5 * time.Second }

func (d routeNetworkDispatch) advance(ctx context.Context, step ports.ApprovedStepRef, approved ports.RouteNetworkWork,
	progress ports.RouteNetworkProgress) (ports.RouteNetworkProgress, error) {
	dns, closeDNS, err := d.openDNS(ctx, step, approved)
	if err != nil {
		return ports.RouteNetworkProgress{}, err
	}
	defer closeDNS()
	if approved.Delete || approved.DNSOnly {
		return d.remove(ctx, step, approved, dns)
	}
	phase := providers.TransitionPhase(progress.Phase)
	if phase == "" {
		phase = providers.PrepareExposure
	}
	state := providers.ExposureTransition{
		Runtime: work.RuntimeDocker, From: providers.Exposure(approved.From), To: providers.Exposure(approved.To),
		Managed: approved.Managed, DNSAccount: ports.ProviderAccountRef(approved.Account), TunnelAccount: ports.ProviderAccountRef(approved.Account),
		PreviousTTL: time.Duration(approved.Input.PreviousTTL) * time.Second, Phase: phase,
		VerifyBy: progress.VerifyBy, RetireAt: progress.RetireAt,
	}
	effects, err := d.effects(step, approved, dns, &state)
	if err != nil {
		return ports.RouteNetworkProgress{}, err
	}
	state, effectErr := providers.AdvanceExposure(ctx, state, effects, time.Now().UTC())
	result := ports.RouteNetworkProgress{Phase: string(state.Phase), VerifyBy: state.VerifyBy, RetireAt: state.RetireAt}
	if state.Phase == providers.ExposureDone && approved.Managed {
		result.Records, err = dns.observe(ctx)
		if err != nil {
			result.Phase = string(providers.ExposureHeld)
			return result, err
		}
	}
	return result, effectErr
}

func (d routeNetworkDispatch) effects(step ports.ApprovedStepRef, w ports.RouteNetworkWork, dns routeDNS,
	state *providers.ExposureTransition) (providers.TransitionEffects, error) {
	effects := providers.TransitionEffects{
		PrepareEdge:   func(ctx context.Context) error { return d.runtime.Paths.Prepare(ctx, step, w, providers.Edge) },
		PrepareTunnel: func(ctx context.Context) error { return d.runtime.Paths.Prepare(ctx, step, w, providers.Tunnel) },
		Verify: func(ctx context.Context, exposure providers.Exposure) error {
			return d.verifyPath(ctx, step, w, dns, exposure)
		},
		Discard: func(ctx context.Context, exposure providers.Exposure) error {
			if state.Phase == providers.RetireExposure && string(exposure) == w.From {
				if err := d.verifyPath(ctx, step, w, dns, providers.Exposure(w.To)); err != nil {
					return err
				}
			}
			return d.runtime.Paths.Retire(ctx, step, w, exposure)
		},
		Finalize: func(context.Context, providers.Exposure) error { return nil },
	}
	if !state.Managed {
		if state.PreviousTTL < time.Second || state.PreviousTTL > 24*time.Hour {
			return providers.TransitionEffects{}, errcode.DNS001
		}
		return effects, nil
	}
	swap, ttl, err := RouteBatch(dns.client, dns.zone, d.installation, w.Completion.Route, dns.before, dns.after)
	if err != nil {
		return providers.TransitionEffects{}, err
	}
	state.PreviousTTL, effects.SwapDNS = ttl, swap
	return effects, nil
}

func (d routeNetworkDispatch) verifyPath(ctx context.Context, step ports.ApprovedStepRef, w ports.RouteNetworkWork,
	dns routeDNS, exposure providers.Exposure) error {
	if w.Managed {
		if err := dns.verify(ctx, string(exposure) == w.To); err != nil {
			return err
		}
	}
	return d.runtime.Paths.Probe(ctx, step, w, exposure)
}

func (d routeNetworkDispatch) remove(ctx context.Context, step ports.ApprovedStepRef, w ports.RouteNetworkWork,
	dns routeDNS) (ports.RouteNetworkProgress, error) {
	if w.Managed {
		err := dns.client.DeleteRouteRecords(ctx, dns.zone, dns.before)
		if err != nil {
			var unknown interface{ OutcomeUnknown() bool }
			if errors.As(err, &unknown) && unknown.OutcomeUnknown() {
				return ports.RouteNetworkProgress{Phase: string(providers.ExposureHeld)}, err
			}
			return ports.RouteNetworkProgress{Phase: string(providers.PrepareExposure)}, err
		}
	}
	if !w.DNSOnly {
		if err := d.runtime.Paths.Retire(ctx, step, w, providers.Exposure(w.From)); err != nil {
			return ports.RouteNetworkProgress{Phase: string(providers.ExposureHeld)}, err
		}
	}
	return ports.RouteNetworkProgress{Phase: string(providers.ExposureDone)}, nil
}

type routeDNS struct {
	client        cloudflare.DNS
	zone          ports.ZoneRef
	before, after []cloudflare.RouteRecord
}

func (d routeNetworkDispatch) openDNS(ctx context.Context, step ports.ApprovedStepRef, w ports.RouteNetworkWork) (routeDNS, func(), error) {
	if !w.Managed {
		return routeDNS{}, func() {}, nil
	}
	if d.runtime.OpenDNS == nil {
		return routeDNS{}, nil, cpipc.ErrConfig
	}
	var zone ports.ZoneRef
	n, err := hex.Decode(zone[:], []byte(w.Input.Zone))
	if err != nil || n != len(zone) || zone == (ports.ZoneRef{}) {
		return routeDNS{}, nil, errcode.DNS001
	}
	marker, err := providers.DNSOwnerMarker(d.installation, w.Completion.Route)
	if err != nil {
		return routeDNS{}, nil, err
	}
	before, err := approvedCloudflareRecords(w.Input.Before, zone, w.Host, marker, w.From, w.RemoteTunnel, true)
	if err != nil {
		return routeDNS{}, nil, err
	}
	after, err := approvedCloudflareRecords(w.Input.After, zone, w.Host, marker, w.To, w.NextRemote, false)
	if err != nil || !w.Delete && !w.DNSOnly && len(after) == 0 {
		return routeDNS{}, nil, errcode.DNS001
	}
	dns, closeDNS, err := d.runtime.OpenDNS(ctx, step, w)
	if err != nil {
		return routeDNS{}, nil, err
	}
	if closeDNS == nil {
		return routeDNS{}, nil, cpipc.ErrConfig
	}
	return routeDNS{client: dns, zone: zone, before: before, after: after}, closeDNS, nil
}

func approvedCloudflareRecords(records []ports.RouteDNSRecord, zone ports.ZoneRef, host, marker, exposure string,
	tunnel ports.ProviderTunnelRef, prior bool) ([]cloudflare.RouteRecord, error) {
	if len(records) > 16 || prior && len(records) == 0 {
		return nil, errcode.DNS001
	}
	out := make([]cloudflare.RouteRecord, 0, len(records))
	for _, record := range records {
		if prior != (record.RemoteRef != "") ||
			(exposure == "tunnel" && (record.Type != "CNAME" || !record.Proxy || record.Value != string(tunnel)+".cfargotunnel.com")) ||
			(exposure == "edge" && record.Type != "A" && record.Type != "AAAA") {
			return nil, errcode.DNS001
		}
		out = append(out, cloudflare.RouteRecord{RemoteRef: record.RemoteRef, TTL: record.TTL,
			Intent: ports.OwnedRecordIntent{Proxy: record.Proxy, Record: ports.ExpectedRecord{
				Zone: zone, Host: ports.Hostname(host), Type: record.Type, Value: record.Value, OwnerMarker: marker,
			}},
		})
	}
	return out, nil
}

func (d routeDNS) verify(ctx context.Context, changed bool) error {
	want := d.before
	if changed {
		want = d.after
	}
	_, err := d.client.ObserveRouteRecords(ctx, d.zone, want)
	return err
}

func (d routeDNS) observe(ctx context.Context) ([]ports.RouteDNSRecord, error) {
	observed, err := d.client.ObserveRouteRecords(ctx, d.zone, d.after)
	if err != nil {
		return nil, err
	}
	result := make([]ports.RouteDNSRecord, 0, len(observed))
	for _, record := range observed {
		result = append(result, ports.RouteDNSRecord{RemoteRef: record.RemoteRef, Type: record.Intent.Record.Type,
			Value: record.Intent.Record.Value, Proxy: record.Intent.Proxy, TTL: record.TTL})
	}
	return result, nil
}
