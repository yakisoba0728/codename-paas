package validate

import (
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"
)

var (
	tailnet             = netip.MustParsePrefix("100.64.0.0/10")
	tailnetMetadata     = netip.MustParseAddr("100.100.100.200")
	repositoryComponent = regexp.MustCompile(`^[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*$`)
)

// PrivateBackendIP accepts addresses suitable for an explicitly approved data path.
func PrivateBackendIP(ip netip.Addr) bool {
	return ip.Zone() == "" && !ip.Is4In6() && ip != tailnetMetadata &&
		(ip.IsPrivate() || tailnet.Contains(ip))
}

func ApplicationHostname(host string) bool {
	name, err := DNSName(host)
	_, ipErr := netip.ParseAddr(name)
	return err == nil && name == host && strings.Contains(name, ".") && ipErr != nil
}

// OCIRepository requires a registry and a canonical repository name without a tag or digest.
func OCIRepository(repository string) bool {
	registry, components, ok := strings.Cut(repository, "/")
	if !ok || len(repository) > 255 {
		return false
	}
	host, port, hasPort := strings.Cut(registry, ":")
	if !hasPort && !strings.Contains(host, ".") && host != "localhost" {
		return false
	}
	name, err := DNSName(host)
	if err != nil || name != host {
		return false
	}
	if hasPort {
		if _, err := Port(port); err != nil {
			return false
		}
	}
	for component := range strings.SplitSeq(components, "/") {
		if !repositoryComponent.MatchString(component) {
			return false
		}
	}
	return true
}

func HTTPProbePath(value string) bool {
	if Text(value, 4096) != nil || !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "\\%#") {
		return false
	}
	target, err := url.ParseRequestURI(value)
	if err != nil || target.IsAbs() || target.RawQuery != "" || target.ForceQuery {
		return false
	}
	clean := path.Clean(target.Path)
	return target.Path == clean || clean != "/" && target.Path == clean+"/"
}
