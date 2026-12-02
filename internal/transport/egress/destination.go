package egress

import (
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
		if !public(addr) {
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

func (destination ApprovedDestination) check(candidate *url.URL) error {
	host, port, err := endpoint(candidate)
	if err != nil || host != destination.host || port != destination.port {
		return ErrDestination
	}
	if destination.scope != "" && candidate.Path != destination.scope &&
		!strings.HasPrefix(candidate.Path, destination.scope+"/") {
		return ErrDestination
	}
	return nil
}

func (destination ApprovedDestination) address() string {
	return net.JoinHostPort(destination.host, destination.port)
}
