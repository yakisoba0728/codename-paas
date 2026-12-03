package routing

import (
	"context"
	"crypto/rand"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const verificationLabel = "_codename-verify."

type DNSChallenge struct {
	claim HostClaim
	value string
}

// IssueDNSChallenge binds a fresh TXT value to the requesting route and host.
func IssueDNSChallenge(spec RouteSpec, expiresAt time.Time) (DNSChallenge, error) {
	if !spec.valid() || expiresAt.IsZero() || len(spec.Host)+len(verificationLabel) > 253 {
		return DNSChallenge{}, errcode.REQ006
	}
	return DNSChallenge{
		claim: HostClaim{
			Host: spec.Host, Installation: spec.Installation, Organization: spec.Organization,
			Route: spec.Resource.ID, VerifiedUntil: expiresAt,
		},
		value: rand.Text(),
	}, nil
}

func (c DNSChallenge) MatchesRoute(org, route runtime.ID) bool {
	return c.claim.Organization == org && c.claim.Route == route && c.value != ""
}

func (c DNSChallenge) Record() (name, value string) {
	return verificationLabel + string(c.claim.Host), c.value
}

type TXTObservations struct {
	Authoritative []string
	Public        []string
}

// TXTObserver resolves the challenge independently at the authority and at a
// public resolver through the configured DNS transport.
type TXTObserver func(context.Context, string) (TXTObservations, error)

// Verify yields domain-control evidence for use with the global reservation.
func (c DNSChallenge) Verify(ctx context.Context, observe TXTObserver, now time.Time) (HostClaim, error) {
	if c.value == "" || observe == nil || now.IsZero() || !c.claim.VerifiedUntil.After(now) {
		return HostClaim{}, errcode.ROUTE002
	}
	name, value := c.Record()
	observed, err := observe(ctx, name)
	if err != nil {
		return HostClaim{}, errcode.New(errcode.ROUTE002, err)
	}
	if !slices.Contains(observed.Authoritative, value) || !slices.Contains(observed.Public, value) {
		return HostClaim{}, errcode.ROUTE002
	}
	return c.claim, nil
}
