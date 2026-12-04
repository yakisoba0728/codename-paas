// Package outbound holds the Egress port vocabulary shared by the CP and the
// agent, which must not link the CP ports package.
package outbound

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
		if err != nil || !strings.Contains(host, ".") || endsInNumber(host) {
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

// endsInNumber matches names such as 127.1, 0x7f.0.0.1 or 10.0.0.1. that URL
// parsers and inet_aton-style resolvers read as IPv4 addresses.
func endsInNumber(host string) bool {
	label := host[strings.LastIndexByte(host, '.')+1:]
	if hex, ok := strings.CutPrefix(label, "0x"); ok {
		return strings.Trim(hex, "0123456789abcdef") == ""
	}
	return strings.Trim(label, "0123456789") == ""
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
	candidate.Host = destination.authority()
	return candidate, nil
}

func (destination ApprovedDestination) authority() string {
	if destination.port != "443" {
		return destination.Address()
	}
	if strings.Contains(destination.host, ":") {
		return "[" + destination.host + "]"
	}
	return destination.host
}

func (destination ApprovedDestination) Address() string {
	return net.JoinHostPort(destination.host, destination.port)
}

func (destination ApprovedDestination) Host() string { return destination.host }
func (destination ApprovedDestination) Port() string { return destination.port }

// BoundedRequest is a single request inside an approved destination.
// Limit caps the response body; zero keeps the default call bound.
type BoundedRequest struct {
	Method          string
	URL             string
	Header          map[string][]string
	Body            []byte
	FollowRedirects bool
	Limit           int64
}

// BoundedResponse holds a fully read response within the configured limits.
// A body-size error may report the HTTP status without returning any body.
type BoundedResponse struct {
	Status int
	Header map[string][]string
	Body   []byte
}

// Egress is the shared bounded outbound HTTP port.
type Egress interface {
	Do(context.Context, ApprovedDestination, BoundedRequest) (BoundedResponse, error)
}

func PublicEgressIP(address netip.Addr) bool { return validate.PublicEgressIP(address) }
