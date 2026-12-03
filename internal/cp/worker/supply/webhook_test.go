package supply

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

func TestVerifiedWebhookUsesLiveHeadAndSkipsDuplicates(t *testing.T) {
	hinted, actual := strings.Repeat("1", 40), strings.Repeat("2", 40)
	payload := []byte(`{"ref":"refs/heads/main","after":"` + hinted + `","repository":{"id":7},"installation":{"id":11}}`)
	key := []byte("fixture-hook-key")
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	org, source, secret := ports.ID{1}, ports.ID{2}, ports.ID{3}
	input := ports.QueuedGitHubDelivery{
		Organization: org, Source: source, Secret: secret, Branch: "main", Repository: 7, Installation: 11,
		Delivery: ports.GitHubDelivery{DeliveryID: ports.ID{4}, Event: "push", Body: payload,
			Signature: "sha256=" + hex.EncodeToString(mac.Sum(nil))},
	}
	var calls, reads int
	worker := Webhooks{
		Secret: func(_ context.Context, gotOrg, gotSecret ports.ID) (secretvalue.Value, error) {
			if gotOrg != org || gotSecret != secret {
				t.Fatal("웹훅의 저장된 조직·키 참조가 바뀜")
			}
			return secretvalue.New(key), nil
		},
		Lookup: GitHubLookup{
			Poll: func(_ context.Context, branch GitHubBranch, _ string) (PolledHead, error) {
				reads++
				if branch.Organization != org || branch.Hook.RepositoryID != 7 || branch.Hook.Ref != "refs/heads/main" {
					t.Fatal("검증된 출처의 승인 참조가 바뀜")
				}
				return PolledHead{Commit: actual}, nil
			},
			Intake: lookupIntake{
				begin: func(context.Context, ports.GitHubLookupKey) (ports.GitHubLookupFence, error) {
					return ports.GitHubLookupFence{Number: 3, ExpiresAt: time.Now().Add(30 * time.Second)}, nil
				},
				complete: func(_ context.Context, got ports.GitHubHeadObservation) (ports.GitHubLookupResult, error) {
					calls++
					if got.Revision.Commit != actual || got.Organization != org || got.Revision.Source != ports.SourceConnectionRef(source) ||
						got.Fence != 3 || got.Delivery != input.Delivery.DeliveryID {
						t.Fatal("웹훅 힌트를 승인하거나 범위를 바꿈")
					}
					return ports.GitHubLookupResult{Accepted: true}, nil
				},
			},
		},
	}
	for _, repeat := range []bool{false, true} {
		valid, err := worker.Verify(t.Context(), input, func(context.Context) (bool, error) { return repeat, nil })
		if err != nil || valid == repeat {
			t.Fatalf("검증 상태 %v/%v", valid, err)
		}
	}
	input.Delivery.Signature = "sha256=" + strings.Repeat("0", 64)
	valid, err := worker.Verify(t.Context(), input, func(context.Context) (bool, error) {
		t.Fatal("서명 검증 전에 중복 판정")
		return false, nil
	})
	if valid || err != nil || calls != 1 || reads != 1 {
		t.Fatalf("접수 횟수 %d, head 조회 %d, 오류 %v", calls, reads, err)
	}
}
