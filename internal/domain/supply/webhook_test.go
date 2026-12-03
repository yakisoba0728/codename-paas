package supply_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/supply"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

type pushInbox struct {
	mu      sync.Mutex
	entries []supply.VerifiedPush
}

func (inbox *pushInbox) AcceptPush(_ context.Context, push supply.VerifiedPush) (bool, error) {
	inbox.mu.Lock()
	defer inbox.mu.Unlock()
	for _, seen := range inbox.entries {
		if seen.Delivery.Source == push.Delivery.Source &&
			(seen.Delivery.DeliveryID == push.Delivery.DeliveryID || seen.Delivery.BodyDigest == push.Delivery.BodyDigest) {
			return false, nil
		}
	}
	inbox.entries = append(inbox.entries, push)
	return true, nil
}

func TestGitHubPushVerification(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	hook := supply.GitHubHook{Source: ports.SourceConnectionRef{1}, RepositoryID: 34, InstallationID: 12, Ref: "refs/heads/main"}
	const candidate = "1234567812345678123456781234567812345678"
	payload := `{"ref":"refs/heads/main","after":"` + candidate + `","repository":{"id":34},"installation":{"id":12}}`
	key := []byte("webhook-fixture")
	secret := secretvalue.New(key)
	t.Cleanup(secret.Destroy)
	sign := func(body string) supply.WebhookReceipt {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(body))
		return supply.WebhookReceipt{
			ID: "72d3162e-cc78-11e3-81ab-4c9367dc0958", Event: "push", Body: []byte(body),
			Signature: "sha256=" + hex.EncodeToString(mac.Sum(nil)), ReceivedAt: now.Add(-time.Minute),
		}
	}

	cases := map[string]supply.WebhookReceipt{
		"wrong repository":   sign(strings.Replace(payload, "34}", "44}", 1)),
		"wrong installation": sign(strings.Replace(payload, "12}", "22}", 1)),
		"wrong branch":       sign(strings.Replace(payload, "/main", "/other", 1)),
		"zero commit":        sign(strings.Replace(payload, candidate, strings.Repeat("0", 40), 1)),
		"deleted branch":     sign(`{"deleted":true,` + payload[1:]),
		"oversized body":     sign(payload + strings.Repeat(" ", supply.MaxWebhookBytes)),
	}
	for _, field := range []string{"forgery", "expired", "future", "other event", "invalid ID"} {
		receipt := sign(payload)
		switch field {
		case "forgery":
			receipt.Body = append(receipt.Body, ' ')
		case "expired":
			receipt.ReceivedAt = now.Add(-supply.DeliveryWindow - time.Second)
		case "future":
			receipt.ReceivedAt = now.Add(time.Second)
		case "other event":
			receipt.Event = "pull_request"
		case "invalid ID":
			receipt.ID = "invalid"
		}
		cases[field] = receipt
	}
	inbox := new(pushInbox)
	for name, receipt := range cases {
		t.Run(name, func(t *testing.T) {
			if err := supply.AcceptGitHubPush(t.Context(), inbox, hook, receipt, secret, now); !errors.Is(err, supply.ErrDelivery) {
				t.Fatalf("invalid delivery: %v", err)
			}
		})
	}

	original := sign(payload)
	concurrent := make(chan error, 8)
	for range cap(concurrent) {
		go func() { concurrent <- supply.AcceptGitHubPush(t.Context(), inbox, hook, original, secret, now) }()
	}
	var accepted int
	for range cap(concurrent) {
		switch err := <-concurrent; {
		case err == nil:
			accepted++
		case errors.Is(err, supply.ErrReplay):
		default:
			t.Errorf("concurrent acceptance: %v", err)
		}
	}
	if accepted != 1 || len(inbox.entries) != 1 || inbox.entries[0].Hint.Commit != candidate {
		t.Fatalf("expected one accepted hint, got %d", accepted)
	}
	original.ID = "ebd3162e-cc78-11e3-81ab-4c9367dc0958"
	original.ReceivedAt = now
	if err := supply.AcceptGitHubPush(t.Context(), inbox, hook, original, secret, now); !errors.Is(err, supply.ErrReplay) {
		t.Fatalf("replay with rewritten delivery headers: %v", err)
	}
	different := sign(payload + " ")
	if err := supply.AcceptGitHubPush(t.Context(), inbox, hook, different, secret, now); !errors.Is(err, supply.ErrReplay) {
		t.Fatalf("reuse of delivery ID: %v", err)
	}
}
