package supply

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	MaxWebhookBytes = 1 << 20
	DeliveryWindow  = 5 * time.Minute
)

var (
	ErrDelivery = errors.New("webhook delivery rejected")
	ErrReplay   = errors.New("webhook delivery already accepted")
	deliveryID  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	commitSHA   = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

type GitHubHook struct {
	Source         ports.SourceConnectionRef
	RepositoryID   int64
	InstallationID int64
	Ref            ports.ApprovedGitRef
}

type WebhookReceipt struct {
	ID, Event, Signature string
	Body                 []byte
	ReceivedAt           time.Time
}

type VerifiedPush struct {
	Delivery ports.VerifiedDelivery
	Hint     ports.SourceRevision
}

// PushInbox commits the trigger and both unique keys (source + delivery ID,
// source + body digest) in one transaction. A duplicate returns false.
type PushInbox interface {
	AcceptPush(context.Context, VerifiedPush) (bool, error)
}

type pushPayload struct {
	Ref          string
	After        string
	Deleted      bool
	Repository   struct{ ID int64 }
	Installation struct{ ID int64 }
}

func AcceptGitHubPush(ctx context.Context, inbox PushInbox, hook GitHubHook, receipt WebhookReceipt, secret secretvalue.Value, now time.Time) error {
	push, err := verifyGitHubPush(hook, receipt, secret, now)
	if err != nil {
		return err
	}
	accepted, err := inbox.AcceptPush(ctx, push)
	if err != nil {
		return err
	}
	if !accepted {
		return ErrReplay
	}
	return nil
}

func verifyGitHubPush(hook GitHubHook, receipt WebhookReceipt, secret secretvalue.Value, now time.Time) (VerifiedPush, error) {
	// GitHub signs only the body. ReceivedAt must come from the local ingress
	// record and the body key must survive changes to unsigned delivery headers.
	if receipt.ReceivedAt.IsZero() || receipt.ReceivedAt.After(now) || now.Sub(receipt.ReceivedAt) > DeliveryWindow ||
		len(receipt.Body) == 0 || len(receipt.Body) > MaxWebhookBytes || receipt.Event != "push" ||
		!deliveryID.MatchString(receipt.ID) || !validSignature(receipt, secret) {
		return VerifiedPush{}, ErrDelivery
	}
	var payload pushPayload
	if err := json.Unmarshal(receipt.Body, &payload); err != nil || payload.Deleted ||
		hook.Source == (ports.SourceConnectionRef{}) || hook.RepositoryID <= 0 || hook.InstallationID <= 0 ||
		payload.Repository.ID != hook.RepositoryID || payload.Installation.ID != hook.InstallationID ||
		!strings.HasPrefix(string(hook.Ref), "refs/heads/") || len(hook.Ref) <= len("refs/heads/") || payload.Ref != string(hook.Ref) ||
		!commitSHA.MatchString(payload.After) || strings.Trim(payload.After, "0") == "" {
		return VerifiedPush{}, ErrDelivery
	}
	return VerifiedPush{
		Delivery: ports.VerifiedDelivery{Source: hook.Source, DeliveryID: strings.ToLower(receipt.ID), BodyDigest: sha256.Sum256(receipt.Body)},
		Hint:     ports.SourceRevision{Source: hook.Source, Ref: hook.Ref, Commit: payload.After},
	}, nil
}

func validSignature(receipt WebhookReceipt, secret secretvalue.Value) bool {
	encoded, ok := strings.CutPrefix(receipt.Signature, "sha256=")
	if !ok || len(encoded) != sha256.Size*2 {
		return false
	}
	signature, err := hex.DecodeString(encoded)
	if err != nil {
		return false
	}
	var valid bool
	err = secret.Reveal(func(key []byte) error {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(receipt.Body)
		valid = hmac.Equal(signature, mac.Sum(nil))
		return nil
	})
	return err == nil && valid
}
