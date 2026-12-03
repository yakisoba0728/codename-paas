package gateway

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type sessionIdentity struct{ installation, organization, agent string }

func sessionIdentityOf(peer Peer) sessionIdentity {
	hello := peer.Identity
	return sessionIdentity{hello.InstallationId, hello.OrgId, hello.AgentId}
}

func quarantineRef(peer Peer) ports.IdentityQuarantineRef {
	hello := peer.Identity
	installation, _ := work.ParseID(hello.InstallationId)
	org, _ := work.ParseID(hello.OrgId)
	agent, _ := work.ParseID(hello.AgentId)
	return ports.IdentityQuarantineRef{
		InstallationID: installation, OrganizationID: org, AgentID: agent,
		EnrollmentGeneration: work.Generation(hello.EnrollmentGeneration), TrustGeneration: work.Generation(hello.TrustGeneration),
	}
}

func connectionAddress(remote string) netip.Addr {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return netip.Addr{}
	}
	ip, _ := netip.ParseAddr(host)
	return ip.WithZone("").Unmap()
}

func (g *Gateway) checkQuarantine(ctx context.Context, peer Peer) error {
	if g.Quarantine == nil {
		return nil
	}
	_, active, err := g.Quarantine.ActiveQuarantine(ctx, quarantineRef(peer))
	if err != nil || active {
		return agentwire.Denied()
	}
	return nil
}

func (g *Gateway) recordQuarantine(ctx context.Context, key ports.IdentityQuarantineRef, record ports.IdentityQuarantine) {
	g.quarantined[key] = record
	if g.Quarantine == nil {
		return
	}
	bounded, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	if g.Quarantine.RecordQuarantine(bounded, record) == nil {
		delete(g.quarantined, key)
	}
}

func duplicateIdentity(key ports.IdentityQuarantineRef, old, peer Peer) ports.IdentityQuarantine {
	return ports.IdentityQuarantine{
		Ref: key, DetectedAt: time.Now().UTC(),
		Previous: ports.IdentityConnection{CertificateFingerprint: old.Fingerprint, Address: old.remote},
		New:      ports.IdentityConnection{CertificateFingerprint: peer.Fingerprint, Address: peer.remote},
	}
}
