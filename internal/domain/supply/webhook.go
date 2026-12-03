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

const MaxWebhookBytes = 1 << 20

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

// PushInbox reserves both unique keys for the hook before running admit.
// It commits the reservation only when admit succeeds. Duplicate deliveries
// return false without invoking admit.
type PushInbox interface {
	AcceptPush(context.Context, ports.VerifiedDelivery, func(context.Context) error) (bool, error)
}

type ResolveHead func(context.Context, GitHubHook) (string, error)

// AdmitRevision submits a provider-verified head to the shared observation intake.
type AdmitRevision func(context.Context, ports.SourceRevision) error

type pushPayload struct {
	Ref          string
	After        string
	Deleted      bool
	Repository   struct{ ID int64 }
	Installation struct{ ID int64 }
}

func AcceptGitHubPush(ctx context.Context, inbox PushInbox, hook GitHubHook, receipt WebhookReceipt, secret secretvalue.Value,
	resolve ResolveHead, admit AdmitRevision) error {
	return AcceptGitHubSignal(ctx, hook, receipt, secret, inbox.AcceptPush, func(ctx context.Context) error {
		head, err := resolve(ctx, hook)
		if err != nil {
			return err
		}
		if !validCommit(head) {
			return ErrDelivery
		}
		return admit(ctx, ports.SourceRevision{Source: hook.Source, Ref: hook.Ref, Commit: head})
	})
}

func AcceptGitHubSignal(ctx context.Context, hook GitHubHook, receipt WebhookReceipt, secret secretvalue.Value,
	acceptPush func(context.Context, ports.VerifiedDelivery, func(context.Context) error) (bool, error), signal func(context.Context) error) error {
	delivery, err := verifyGitHubPush(hook, receipt, secret)
	if err != nil {
		return err
	}
	accepted, err := acceptPush(ctx, delivery, signal)
	if err != nil {
		return err
	}
	if !accepted {
		return ErrReplay
	}
	return nil
}

func verifyGitHubPush(hook GitHubHook, receipt WebhookReceipt, secret secretvalue.Value) (ports.VerifiedDelivery, error) {
	// GitHub signs the body only. ReceivedAt is ingress metadata for audit and ordering.
	if len(receipt.Body) == 0 || len(receipt.Body) > MaxWebhookBytes || receipt.Event != "push" ||
		!deliveryID.MatchString(receipt.ID) || !validSignature(receipt, secret) {
		return ports.VerifiedDelivery{}, ErrDelivery
	}
	var payload pushPayload
	if err := json.Unmarshal(receipt.Body, &payload); err != nil || payload.Deleted ||
		hook.Source == (ports.SourceConnectionRef{}) || hook.RepositoryID <= 0 || hook.InstallationID <= 0 ||
		payload.Repository.ID != hook.RepositoryID || payload.Installation.ID != hook.InstallationID ||
		!strings.HasPrefix(string(hook.Ref), "refs/heads/") || len(hook.Ref) <= len("refs/heads/") || payload.Ref != string(hook.Ref) ||
		!validCommit(payload.After) {
		return ports.VerifiedDelivery{}, ErrDelivery
	}
	return ports.VerifiedDelivery{Source: hook.Source, DeliveryID: strings.ToLower(receipt.ID), BodyDigest: sha256.Sum256(receipt.Body)}, nil
}

func validCommit(value string) bool {
	return commitSHA.MatchString(value) && strings.Trim(value, "0") != ""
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

func VerifyGitHubPing(receipt WebhookReceipt, secret secretvalue.Value) bool {
	return receipt.Event == "ping" && VerifyGitHubSignature(receipt, secret)
}

func VerifyGitHubSignature(receipt WebhookReceipt, secret secretvalue.Value) bool {
	return (receipt.Event == "push" || receipt.Event == "ping") && len(receipt.Body) > 0 && len(receipt.Body) <= MaxWebhookBytes &&
		deliveryID.MatchString(receipt.ID) && validSignature(receipt, secret)
}
