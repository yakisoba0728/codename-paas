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
	entries []ports.VerifiedDelivery
}

func (inbox *pushInbox) AcceptPush(ctx context.Context, delivery ports.VerifiedDelivery, admit func(context.Context) error) (bool, error) {
	inbox.mu.Lock()
	defer inbox.mu.Unlock()
	for _, seen := range inbox.entries {
		if seen.Source == delivery.Source && (seen.DeliveryID == delivery.DeliveryID || seen.BodyDigest == delivery.BodyDigest) {
			return false, nil
		}
	}
	if err := admit(ctx); err != nil {
		return false, err
	}
	inbox.entries = append(inbox.entries, delivery)
	return true, nil
}

var hook = supply.GitHubHook{Source: ports.SourceConnectionRef{1}, RepositoryID: 34, InstallationID: 12, Ref: "refs/heads/main"}

const (
	candidate = "1234567812345678123456781234567812345678"
	head      = "abcdefababcdefababcdefababcdefababcdefab"
	payload   = `{"ref":"refs/heads/main","after":"` + candidate + `","repository":{"id":34},"installation":{"id":12}}`
	firstID   = "72d3162e-cc78-11e3-81ab-4c9367dc0958"
	nextID    = "ebd3162e-cc78-11e3-81ab-4c9367dc0958"
)

func signedPush(t *testing.T) (secretvalue.Value, func(string) supply.WebhookReceipt) {
	t.Helper()
	key := []byte("webhook-fixture")
	secret := secretvalue.New(key)
	t.Cleanup(secret.Destroy)
	return secret, func(body string) supply.WebhookReceipt {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(body))
		return supply.WebhookReceipt{
			ID: firstID, Event: "push", Body: []byte(body),
			Signature: "sha256=" + hex.EncodeToString(mac.Sum(nil)), ReceivedAt: time.Now().Add(-6 * time.Minute),
		}
	}
}

func TestGitHubPushVerification(t *testing.T) {
	t.Parallel()
	secret, sign := signedPush(t)
	inbox := new(pushInbox)
	cases := map[string]supply.WebhookReceipt{
		"wrong repository":   sign(strings.Replace(payload, "34}", "44}", 1)),
		"wrong installation": sign(strings.Replace(payload, "12}", "22}", 1)),
		"wrong branch":       sign(strings.Replace(payload, "/main", "/other", 1)),
		"zero commit":        sign(strings.Replace(payload, candidate, strings.Repeat("0", 40), 1)),
		"deleted branch":     sign(`{"deleted":true,` + payload[1:]),
		"oversized body":     sign(payload + strings.Repeat(" ", supply.MaxWebhookBytes)),
	}
	for _, field := range []string{"forgery", "other event", "invalid ID"} {
		receipt := sign(payload)
		switch field {
		case "forgery":
			receipt.Body = append(receipt.Body, ' ')
		case "other event":
			receipt.Event = "pull_request"
		case "invalid ID":
			receipt.ID = "invalid"
		}
		cases[field] = receipt
	}
	for name, receipt := range cases {
		t.Run(name, func(t *testing.T) {
			if err := supply.AcceptGitHubPush(t.Context(), inbox, hook, receipt, secret, nil, nil); !errors.Is(err, supply.ErrDelivery) {
				t.Fatalf("invalid delivery: %v", err)
			}
		})
	}
}

func TestGitHubPushReplay(t *testing.T) {
	t.Parallel()
	secret, sign := signedPush(t)
	inbox := new(pushInbox)
	var lookups int
	resolve := func(_ context.Context, target supply.GitHubHook) (string, error) {
		if target != hook {
			t.Errorf("resolved a different hook: %+v", target)
		}
		lookups++
		return head, nil
	}
	revisions := map[ports.SourceRevision]struct{}{}
	admit := func(_ context.Context, revision ports.SourceRevision) error {
		revisions[revision] = struct{}{}
		return nil
	}
	submit := func(receipt supply.WebhookReceipt) error {
		return supply.AcceptGitHubPush(t.Context(), inbox, hook, receipt, secret, resolve, admit)
	}
	original := sign(payload)
	concurrent := make(chan error, 8)
	for range cap(concurrent) {
		go func() { concurrent <- submit(original) }()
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
	if accepted != 1 || lookups != 1 || len(inbox.entries) != 1 {
		t.Fatalf("accepted %d deliveries after %d lookups", accepted, lookups)
	}
	rewritten := original
	rewritten.ID = nextID
	if err := submit(rewritten); !errors.Is(err, supply.ErrReplay) {
		t.Fatalf("replay with rewritten delivery headers: %v", err)
	}
	if err := submit(sign(payload + " ")); !errors.Is(err, supply.ErrReplay) {
		t.Fatalf("reuse of delivery ID: %v", err)
	}
	inbox.entries = nil
	original.ReceivedAt = time.Now()
	if err := submit(original); err != nil {
		t.Fatal(err)
	}
	want := ports.SourceRevision{Source: hook.Source, Ref: hook.Ref, Commit: head}
	if _, found := revisions[want]; !found || len(revisions) != 1 || lookups != 2 {
		t.Fatalf("expired inbox replay admitted another revision or used the payload SHA: %+v", revisions)
	}
}

func TestGitHubPushRetriesAfterAdmissionFailure(t *testing.T) {
	t.Parallel()
	secret, sign := signedPush(t)
	inbox := new(pushInbox)
	receipt := sign(payload)
	transient := errors.New("fixture unavailable")
	resolve := func(context.Context, supply.GitHubHook) (string, error) { return head, nil }
	admit := func(context.Context, ports.SourceRevision) error { return transient }
	if err := supply.AcceptGitHubPush(t.Context(), inbox, hook, receipt, secret, resolve, admit); !errors.Is(err, transient) {
		t.Fatal(err)
	}
	resolve = func(context.Context, supply.GitHubHook) (string, error) { return "", nil }
	if err := supply.AcceptGitHubPush(t.Context(), inbox, hook, receipt, secret, resolve, admit); !errors.Is(err, supply.ErrDelivery) {
		t.Fatal(err)
	}
	if len(inbox.entries) != 0 {
		t.Fatal("failed delivery reserved a replay key")
	}
}
