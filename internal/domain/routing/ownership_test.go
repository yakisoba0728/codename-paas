package routing

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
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
