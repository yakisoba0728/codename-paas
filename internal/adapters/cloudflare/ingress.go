package cloudflare

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

const http01Path = `^/\.well-known/acme-challenge/[A-Za-z0-9_-]+$`

type ingressRule struct {
	Host          ports.Hostname             `json:"hostname,omitempty"`
	Service       string                     `json:"service"`
	Path          string                     `json:"path,omitempty"`
	OriginRequest map[string]json.RawMessage `json:"originRequest,omitempty"`
}

type tunnelConfig struct {
	Ingress       []ingressRule              `json:"ingress"`
	OriginRequest map[string]json.RawMessage `json:"originRequest,omitempty"`
	WarpRouting   *struct{ Enabled bool }    `json:"warp-routing,omitempty"`
}

type configResult struct {
	TunnelID string       `json:"tunnel_id"`
	Source   string       `json:"source"`
	Version  *uint64      `json:"version"`
	Config   tunnelConfig `json:"config"`
}

func (c configResult) matches(ref ports.ProviderTunnelRef, config tunnelConfig) bool {
	return c.TunnelID == string(ref) && c.Source == "cloudflare" && c.Version != nil &&
		len(c.Config.OriginRequest) == 0 && (c.Config.WarpRouting == nil || !c.Config.WarpRouting.Enabled) &&
		slices.EqualFunc(c.Config.Ingress, config.Ingress, func(a, b ingressRule) bool {
			return a.Host == b.Host && a.Service == b.Service && a.Path == b.Path && len(a.OriginRequest) == 0
		})
}

func (t *Tunnel) ApplyIngress(ctx context.Context, ref ports.ProviderTunnelRef, intent ports.IngressIntent) (ports.ConfigurationReceipt, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !slices.Contains(t.binding.Routes, IngressRoute{Host: intent.Host, Target: intent.Target, HTTP01Target: intent.HTTP01Target}) {
		return ports.ConfigurationReceipt{}, errcode.PROVIDER001
	}
	if err := t.requireLive(ctx, ref); err != nil {
		return ports.ConfigurationReceipt{}, err
	}

	var desired tunnelConfig
	for _, route := range t.binding.Routes {
		if route.HTTP01Target.IsValid() {
			desired.Ingress = append(desired.Ingress, ingressRule{
				Host: route.Host, Service: "http://" + route.HTTP01Target.String(), Path: http01Path,
			})
		}
		desired.Ingress = append(desired.Ingress, ingressRule{Host: route.Host, Service: "http://" + route.Target.String()})
	}
	desired.Ingress = append(desired.Ingress, ingressRule{Service: "http_status:404"})
	path := t.path() + "/" + string(ref) + "/configurations"
	current, err := t.readConfig(ctx, path, ref)
	if err != nil {
		return ports.ConfigurationReceipt{}, err
	}
	if current.matches(ref, desired) && *current.Version >= intent.Version && *current.Version-intent.Version <= 1 {
		return ports.ConfigurationReceipt{Version: *current.Version}, nil
	}
	if current.Version == nil || *current.Version != intent.Version {
		return ports.ConfigurationReceipt{}, errcode.TUN001
	}
	return t.writeConfig(ctx, path, ref, intent.Version, desired)
}

func (t *Tunnel) readConfig(ctx context.Context, path string, ref ports.ProviderTunnelRef) (configResult, error) {
	var result configResult
	err := t.client.call(ctx, "GET", path, nil, &result)
	if notFound(err) {
		var initial uint64
		return configResult{Version: &initial}, nil
	}
	if err == nil && (result.TunnelID != string(ref) || result.Source != "cloudflare" || result.Version == nil) {
		err = errcode.PROVIDER002
	}
	return result, err
}

func (t *Tunnel) writeConfig(ctx context.Context, path string, ref ports.ProviderTunnelRef, version uint64, config tunnelConfig) (ports.ConfigurationReceipt, error) {
	body, err := json.Marshal(struct {
		Config tunnelConfig `json:"config"`
	}{config})
	if err != nil {
		return ports.ConfigurationReceipt{}, errcode.REQ006
	}
	var result configResult
	err = t.client.call(ctx, "PUT", path, body, &result)
	if err == nil && result.matches(ref, config) && *result.Version > version && *result.Version-version == 1 {
		return ports.ConfigurationReceipt{Version: *result.Version}, nil
	}
	if err == nil {
		err = &Failure{unknown: true, code: errcode.PROVIDER002}
	}
	if unknown(err) {
		observed, checkErr := t.readConfig(ctx, path, ref)
		if checkErr == nil && observed.matches(ref, config) && *observed.Version > version && *observed.Version-version == 1 {
			return ports.ConfigurationReceipt{Version: *observed.Version}, nil
		}
	}
	return ports.ConfigurationReceipt{}, err
}
