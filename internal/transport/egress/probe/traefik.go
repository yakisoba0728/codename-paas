package probe

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"strings"

	"github.com/codename-dev/codename/internal/platform/validate"
)

// LocalTraefikRevision reads the loaded File provider router through the edge's
// loopback-only administrative listener.
func LocalTraefikRevision(ctx context.Context, endpoint netip.AddrPort, host string) (string, error) {
	if !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 || !validate.ApplicationHostname(host) {
		return "", ErrDestination
	}
	target := url.URL{Scheme: "http", Host: endpoint.String(), Path: "/api/http/routers", RawQuery: "per_page=1000"}
	response, err := get(ctx, target, "", nil)
	if err != nil {
		return "", err
	}
	if response.StatusCode != 200 {
		return "", errors.Join(ErrDestination, response.Body.Close())
	}
	revision, err := TraefikRevision(response.Body, host)
	return revision, errors.Join(err, response.Body.Close())
}

// TraefikRevision checks the private API response for the active File provider router.
func TraefikRevision(data io.Reader, host string) (string, error) {
	if !validate.ApplicationHostname(host) {
		return "", ErrDestination
	}
	var routers []struct {
		Name, Rule, Service, Status string
	}
	if err := json.NewDecoder(io.LimitReader(data, 1<<20)).Decode(&routers); err != nil {
		return "", err
	}
	match := ""
	for _, router := range routers {
		key, file := strings.CutSuffix(router.Name, "@file")
		if !file || !strings.HasPrefix(key, "route-") || router.Rule != "Host(`"+host+"`)" {
			continue
		}
		revision, known := strings.CutPrefix(strings.TrimSuffix(router.Service, "@file"), key+"-")
		if _, err := hex.DecodeString(revision); !known || err != nil || len(revision) != 64 || match != "" || router.Status != "enabled" {
			return "", ErrDestination
		}
		match = revision
	}
	return match, nil
}

// TraefikRoute observes reachability within a stable File provider revision.
func TraefikRoute(read func() (string, error), request func() (int, error)) (int, string, error) {
	before, err := read()
	if err != nil {
		return 0, "", err
	}
	status, err := request()
	if err != nil {
		return 0, "", err
	}
	after, err := read()
	if before != after {
		return status, "", err
	}
	return status, after, err
}

// LocalTraefikBackends reads the server URLs from one active File provider service.
func LocalTraefikBackends(ctx context.Context, endpoint netip.AddrPort, host, name, revision string) ([]string, error) {
	current, err := LocalTraefikRevision(ctx, endpoint, host)
	if err != nil || current != revision || revision == "" {
		return nil, ErrDestination
	}
	target := url.URL{Scheme: "http", Host: endpoint.String(), Path: "/api/http/services/" + name + "-" + revision + "@file"}
	response, err := get(ctx, target, "", nil)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != 200 {
		return nil, errors.Join(ErrDestination, response.Body.Close())
	}
	var service struct {
		Name, Status string
		LoadBalancer *struct {
			Servers []struct{ URL string }
		}
	}
	err = json.NewDecoder(io.LimitReader(response.Body, 1<<16)).Decode(&service)
	if err = errors.Join(err, response.Body.Close()); err != nil {
		return nil, err
	}
	current, err = LocalTraefikRevision(ctx, endpoint, host)
	if err != nil || current != revision || service.Name != name+"-"+revision+"@file" ||
		service.Status != "enabled" || service.LoadBalancer == nil || len(service.LoadBalancer.Servers) > 32 {
		return nil, ErrDestination
	}
	backends := make([]string, 0, len(service.LoadBalancer.Servers))
	for _, server := range service.LoadBalancer.Servers {
		backends = append(backends, server.URL)
	}
	return backends, nil
}
