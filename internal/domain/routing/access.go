package routing

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type AccessProfile string

const (
	AccessLocal     AccessProfile = "local"
	AccessTailscale AccessProfile = "tailscale"
	AccessLAN       AccessProfile = "lan"
	AccessPublic    AccessProfile = "public"
)

type AccessConfig struct {
	Profile               AccessProfile
	OriginHost            runtime.ApprovedHostname
	OriginTLS             bool
	PublicOptIn           bool
	AdminMFAConfigured    bool
	LoginRateLimitEnabled bool
}

type AccessEvidence struct {
	AccessProfile            AccessProfile
	ManagementOrigin         string
	PublicExposure           bool
	ListenAddresses          []netip.Addr
	ListenPorts              []uint16
	PublicManagementPorts    []uint16
	Ingress                  IngressPath
	ManagementTLSTermination string
	AdminMFAConfigured       bool
	LoginRateLimitEnabled    bool
}

// CheckAccess accepts listeners from the trusted installation boundary. The
// list includes the TLS frontend, when present, and the local management origin.
func CheckAccess(config AccessConfig, frontend, origin netip.AddrPort) (AccessEvidence, error) {
	if config.Profile == "" {
		config.Profile = AccessLocal
	}
	if !origin.IsValid() || origin.Port() == 0 || origin.Addr().Is4In6() || origin.Addr().Zone() != "" {
		return AccessEvidence{}, errcode.REQ006
	}
	evidence := AccessEvidence{
		AccessProfile: config.Profile, AdminMFAConfigured: config.AdminMFAConfigured,
		LoginRateLimitEnabled: config.LoginRateLimitEnabled,
		ListenAddresses:       []netip.Addr{origin.Addr()}, ListenPorts: []uint16{origin.Port()},
		PublicManagementPorts: []uint16{},
	}
	if err := evidence.setPath(config, frontend, origin); err != nil {
		return AccessEvidence{}, err
	}
	return evidence, nil
}

func (e *AccessEvidence) setPath(config AccessConfig, frontend, origin netip.AddrPort) error {
	switch config.Profile {
	case AccessLocal, AccessLAN:
		if frontend != (netip.AddrPort{}) || !permittedOrigin(config, origin.Addr()) {
			return errcode.REQ006
		}
		e.Ingress, e.ManagementTLSTermination = Local, "local"
		if config.Profile == AccessLAN {
			e.Ingress = PrivateLAN
		}
		host := origin.Addr().String()
		if config.OriginHost != "" {
			host = string(config.OriginHost)
		}
		scheme := "http://"
		if config.OriginTLS {
			scheme = "https://"
		}
		e.ManagementOrigin = scheme + net.JoinHostPort(host, strconv.Itoa(int(origin.Port())))
	case AccessTailscale, AccessPublic:
		return e.setFrontend(config, frontend, origin)
	default:
		return errcode.REQ006
	}
	return nil
}

func (e *AccessEvidence) setFrontend(config AccessConfig, frontend, origin netip.AddrPort) error {
	if !origin.Addr().IsLoopback() || !validHost(config.OriginHost) || !frontend.IsValid() ||
		frontend.Port() != 443 || frontend.Addr().Is4In6() || frontend.Addr().Zone() != "" {
		return errcode.REQ006
	}
	addr := frontend.Addr()
	if config.Profile == AccessTailscale {
		if !tailnetAddress(addr) || !strings.HasSuffix(string(config.OriginHost), ".ts.net") {
			return errcode.REQ006
		}
		e.Ingress, e.ManagementTLSTermination = Tailnet, "tailscale"
	} else {
		if !ports.PublicEgressIP(addr) || !config.PublicOptIn || !config.AdminMFAConfigured || !config.LoginRateLimitEnabled {
			return errcode.REQ006
		}
		e.Ingress, e.ManagementTLSTermination = DirectEdge, "edge"
		e.PublicExposure = true
		e.PublicManagementPorts = []uint16{frontend.Port()}
	}
	e.ManagementOrigin = "https://" + string(config.OriginHost)
	e.ListenAddresses = append(e.ListenAddresses, addr)
	if !slices.Contains(e.ListenPorts, frontend.Port()) {
		e.ListenPorts = append(e.ListenPorts, frontend.Port())
	}
	return nil
}

func permittedOrigin(config AccessConfig, addr netip.Addr) bool {
	if config.Profile == AccessLocal {
		return addr.IsLoopback() && (config.OriginHost == "" || config.OriginHost == "localhost")
	}
	return addr.IsPrivate() && !tailnetAddress(addr) && config.OriginTLS &&
		(config.OriginHost == "" || validHost(config.OriginHost))
}

var (
	tailnetIPv4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnetIPv6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

func tailnetAddress(addr netip.Addr) bool {
	return (tailnetIPv4.Contains(addr) || tailnetIPv6.Contains(addr)) && addr != netip.MustParseAddr("100.100.100.200")
}
