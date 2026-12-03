package routing

import (
	"context"
	"crypto/rand"
	"slices"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const verificationLabel = "_codename-verify."

type DNSChallenge struct {
	claim   HostClaim
	pending PendingTXT
}

// IssueDNSChallenge binds a fresh TXT value to the requesting route and host.
func IssueDNSChallenge(spec RouteSpec, expiresAt time.Time) (DNSChallenge, error) {
	if !spec.valid() || expiresAt.IsZero() || len(spec.Host)+len(verificationLabel) > 253 {
		return DNSChallenge{}, errcode.REQ006
	}
	return DNSChallenge{
		claim: HostClaim{
			Host: spec.Host, Installation: spec.Installation, Organization: spec.Organization,
			Route: spec.Resource.ID,
		},
		pending: PendingTXT{Value: rand.Text(), ExpiresAt: expiresAt},
	}, nil
}

func (c DNSChallenge) MatchesRoute(org, route runtime.ID) bool {
	return c.claim.Organization == org && c.claim.Route == route && c.pending.Value != ""
}

func (c DNSChallenge) Record() (name, value string) {
	return verificationLabel + string(c.claim.Host), c.pending.Value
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
	if c.pending.Value == "" || observe == nil || now.IsZero() || !c.pending.ExpiresAt.After(now) {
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

// PendingTXT is scoped to installation, organization and hostname in storage.
type PendingTXT = ports.PendingTXT

type PendingTXTStore = ports.PendingTXTStore

func ChallengeForRoute(ctx context.Context, store PendingTXTStore, spec RouteSpec, now time.Time) (DNSChallenge, error) {
	if store == nil || now.IsZero() {
		return DNSChallenge{}, errcode.REQ006
	}
	challenge, err := IssueDNSChallenge(spec, now.Add(DefaultChallengeTTL))
	if err != nil {
		return DNSChallenge{}, err
	}
	key := challenge.claim
	key.Route = runtime.ID{}
	token, err := store.GetOrIssue(ctx, key, challenge.pending, now)
	if err != nil || !token.ExpiresAt.After(now) || !validTXTToken(token.Value) {
		return DNSChallenge{}, errcode.New(errcode.ROUTE002, err)
	}
	challenge.pending = token
	return challenge, nil
}

func validTXTToken(value string) bool {
	return len(value) == 26 && !strings.ContainsFunc(value, func(c rune) bool {
		return (c < 'A' || c > 'Z') && (c < '2' || c > '7')
	})
}

type HostBindingStore = ports.HostBindingStore

type ManagedHostProof func(context.Context, RouteSpec) error

// BindHost uses TXT for the initial manual binding and zone authority for a
// managed binding. A reservation remains valid until the route releases it.
func BindHost(ctx context.Context, store HostBindingStore, spec RouteSpec, managed ManagedHostProof, challenge DNSChallenge, observe TXTObserver, now time.Time) error {
	if store == nil || !spec.valid() {
		return errcode.REQ006
	}
	wanted := HostClaim{Host: spec.Host, Installation: spec.Installation, Organization: spec.Organization, Route: spec.Resource.ID}
	current, err := store.Lookup(ctx, spec.Host)
	if err != nil || current != (HostClaim{}) {
		if err == nil && current == wanted {
			return nil
		}
		return errcode.New(errcode.ROUTE001, err)
	}
	if managed != nil {
		if err := managed(ctx, spec); err != nil {
			return errcode.New(errcode.ROUTE002, err)
		}
		return store.Reserve(ctx, wanted, PendingTXT{})
	}
	if challenge.claim != wanted {
		return errcode.ROUTE002
	}
	if _, err := challenge.Verify(ctx, observe, now); err != nil {
		return err
	}
	return store.Reserve(ctx, wanted, challenge.pending)
}

// ReadDNSChallenge restores a stored challenge; an invalid claim or token never verifies.
func ReadDNSChallenge(claim ports.HostClaim, token ports.PendingTXT) DNSChallenge {
	if claim.Installation == (ports.ID{}) || claim.Organization == (ports.ID{}) || claim.Route == (ports.ID{}) ||
		!validHost(claim.Host) || !validTXTToken(token.Value) {
		return DNSChallenge{}
	}
	return DNSChallenge{claim: claim, pending: token}
}

func VerifyPendingHost(ctx context.Context, claim ports.HostClaim, token ports.PendingTXT, observe TXTObserver, now time.Time) error {
	_, err := ReadDNSChallenge(claim, token).Verify(ctx, observe, now)
	return err
}
