package routing

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestDNSOwnership(t *testing.T) {
	now := time.Now()
	spec, auth := routeFixture(now)
	challenge, err := IssueDNSChallenge(spec, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	name, value := challenge.Record()
	if name != "_codename-verify.app.example.test" || value == "" {
		t.Fatal("TXT 챌린지 값이 잘못되었습니다.")
	}
	observations := TXTObservations{Authoritative: []string{value}, Public: []string{value}}
	observe := func(_ context.Context, queried string) (TXTObservations, error) {
		if queried != name {
			t.Fatalf("잘못된 TXT 조회: %q", queried)
		}
		return observations, nil
	}
	verified, err := challenge.Verify(t.Context(), observe, now)
	if err != nil {
		t.Fatal(err)
	}
	auth.claim = verified
	testOwner(t, spec, auth, now, TraefikACME)
	other := spec
	other.Resource.ID[0]++
	if _, err := Authorize(t.Context(), auth, other, now); !errors.Is(err, errcode.ROUTE001) {
		t.Fatalf("다른 라우트의 검증 증거 수락: %v", err)
	}
	observations.Public = []string{"other"}
	if _, err := challenge.Verify(t.Context(), observe, now); !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("공용 리졸버와 일치하지 않는 TXT 수락: %v", err)
	}
	observations.Public = []string{value}
	observations.Authoritative = nil
	if _, err := challenge.Verify(t.Context(), observe, now); !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("권한 서버와 일치하지 않는 TXT 수락: %v", err)
	}
	if _, err := challenge.Verify(t.Context(), observe, now.Add(time.Hour)); !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("만료 TXT 수락: %v", err)
	}
}

type ownershipStore struct {
	tokens map[HostClaim]PendingTXT
	bound  HostClaim
	token  PendingTXT
}

func (s *ownershipStore) GetOrIssue(_ context.Context, host HostClaim, issued PendingTXT, now time.Time) (PendingTXT, error) {
	if old := s.tokens[host]; old.ExpiresAt.After(now) {
		return old, nil
	}
	s.tokens[host] = issued
	return issued, nil
}

func (s *ownershipStore) Lookup(context.Context, runtime.ApprovedHostname) (HostClaim, error) {
	return s.bound, nil
}

func (s *ownershipStore) Reserve(_ context.Context, claim HostClaim, consumed PendingTXT) error {
	s.bound, s.token = claim, consumed
	return nil
}

func TestPendingTXTReuseAndPermanentBinding(t *testing.T) {
	now := time.Now()
	spec, _ := routeFixture(now)
	store := &ownershipStore{tokens: make(map[HostClaim]PendingTXT)}
	issue := func(spec RouteSpec, at time.Time) DNSChallenge {
		t.Helper()
		value, err := ChallengeForRoute(t.Context(), store, spec, at)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	first := issue(spec, now)
	if !first.pending.ExpiresAt.Equal(now.Add(7*24*time.Hour)) || !validTXTToken(first.pending.Value) || store.bound != (HostClaim{}) {
		t.Fatal("invalid pending TXT or unexpected reservation")
	}
	anotherRoute := spec
	anotherRoute.Resource.ID[0]++
	if got := issue(anotherRoute, now.Add(time.Hour)); got.pending != first.pending || !got.MatchesRoute(spec.Organization, anotherRoute.Resource.ID) {
		t.Fatal("same organization and hostname must reuse the token")
	}
	anotherOrg := spec
	anotherOrg.Organization[0]++
	if got := issue(anotherOrg, now); got.pending.Value == first.pending.Value {
		t.Fatal("organizations shared a token")
	}
	if got := issue(anotherRoute, first.pending.ExpiresAt); got.pending.Value == first.pending.Value {
		t.Fatal("expired token was retained")
	}
	current := issue(spec, first.pending.ExpiresAt)
	observe := func(context.Context, string) (TXTObservations, error) {
		return TXTObservations{Authoritative: []string{current.pending.Value}, Public: []string{current.pending.Value}}, nil
	}
	if err := BindHost(t.Context(), store, spec, nil, first, observe, first.pending.ExpiresAt); !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("expired TXT binding: %v", err)
	}
	if err := BindHost(t.Context(), store, spec, nil, current, observe, first.pending.ExpiresAt); err != nil || store.token != current.pending {
		t.Fatalf("manual binding: %v", err)
	}
	if err := BindHost(t.Context(), store, spec, nil, DNSChallenge{}, nil, now.Add(30*24*time.Hour)); err != nil {
		t.Fatalf("bound name required periodic TXT: %v", err)
	}
	if err := BindHost(t.Context(), store, anotherOrg, nil, DNSChallenge{}, nil, now); !errors.Is(err, errcode.ROUTE001) {
		t.Fatalf("foreign reserved name: %v", err)
	}
}

func TestManagedHostBindingUsesZoneProof(t *testing.T) {
	spec, _ := routeFixture(time.Now())
	store := new(ownershipStore)
	verify := func(_ context.Context, got RouteSpec) error {
		if got != spec {
			t.Fatal("incorrect scoped managed host")
		}
		return nil
	}
	if err := BindHost(t.Context(), store, spec, verify, DNSChallenge{}, nil, time.Time{}); err != nil ||
		store.bound.Host != spec.Host || store.token != (PendingTXT{}) {
		t.Fatalf("managed binding: %v", err)
	}
}
