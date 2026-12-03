package ports

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"path"
	"strings"

	"github.com/codename-dev/codename/internal/platform/validate"
)

var ErrDestination = errors.New("egress destination was denied")

// ApprovedDestination binds a request to a trusted HTTPS origin and path subtree.
type ApprovedDestination struct {
	host, port, scope string
}

// ApproveDestination is for trusted configuration or an already authorized policy decision.
func ApproveDestination(scope string) (ApprovedDestination, error) {
	destination, err := parseURL(scope)
	if err != nil || destination.RawQuery != "" || destination.ForceQuery {
		return ApprovedDestination{}, ErrDestination
	}
	host, port, err := endpoint(destination)
	if err != nil {
		return ApprovedDestination{}, err
	}
	return ApprovedDestination{host: host, port: port, scope: strings.TrimSuffix(destination.Path, "/")}, nil
}

func parseURL(raw string) (*url.URL, error) {
	if validate.Text(raw, 8192) != nil || strings.Contains(raw, "#") {
		return nil, ErrDestination
	}
	candidate, err := url.Parse(raw)
	if err != nil || candidate.Scheme != "https" || candidate.Host == "" ||
		candidate.Opaque != "" || candidate.User != nil || !validPath(candidate) {
		return nil, ErrDestination
	}
	return candidate, nil
}

func validPath(candidate *url.URL) bool {
	value := candidate.Path
	if candidate.RawPath != "" || strings.ContainsAny(value, "\\%") || validate.Text(value, 4096) != nil {
		return false
	}
	return value == "" || value == path.Clean(value) || value == path.Clean(value)+"/"
}

func endpoint(candidate *url.URL) (host, port string, err error) {
	host = candidate.Hostname()
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if !PublicEgressIP(addr) {
			return "", "", ErrDestination
		}
		host = addr.Unmap().String()
	} else {
		host, err = validate.DNSName(host)
		if err != nil || !strings.Contains(host, ".") {
			return "", "", ErrDestination
		}
	}
	port = candidate.Port()
	if port == "" && !strings.HasSuffix(candidate.Host, ":") {
		port = "443"
	}
	if _, err = validate.Port(port); err != nil {
		return "", "", ErrDestination
	}
	return host, port, nil
}

// ResolveURL checks the URL against the approved origin and path and normalizes its authority.
func (destination ApprovedDestination) ResolveURL(raw string) (*url.URL, error) {
	candidate, err := parseURL(raw)
	if err != nil {
		return nil, err
	}
	host, port, err := endpoint(candidate)
	if err != nil || host != destination.host || port != destination.port {
		return nil, ErrDestination
	}
	if destination.scope != "" && candidate.Path != destination.scope &&
		!strings.HasPrefix(candidate.Path, destination.scope+"/") {
		return nil, ErrDestination
	}
	candidate.Host = destination.Address()
	return candidate, nil
}

func (destination ApprovedDestination) Address() string {
	return net.JoinHostPort(destination.host, destination.port)
}

func (destination ApprovedDestination) Host() string { return destination.host }
func (destination ApprovedDestination) Port() string { return destination.port }

// BoundedRequest is a single request inside an approved destination.
type BoundedRequest struct {
	Method           string
	URL              string
	Header           map[string][]string
	Body             []byte
	DisableRedirects bool
}

// BoundedResponse holds a fully read response within the configured limits.
type BoundedResponse struct {
	Status int
	Header map[string][]string
	Body   []byte
}

// Egress is the shared bounded outbound HTTP port.
type Egress interface {
	Do(context.Context, ApprovedDestination, BoundedRequest) (BoundedResponse, error)
}

var publicV6 = netip.MustParsePrefix("2000::/3")

var deniedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

// PublicEgressIP reports whether an address can be dialed by the outbound adapter.
func PublicEgressIP(address netip.Addr) bool {
	if address.Zone() != "" {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || (address.Is6() && !publicV6.Contains(address)) {
		return false
	}
	for _, prefix := range deniedNetworks {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}
