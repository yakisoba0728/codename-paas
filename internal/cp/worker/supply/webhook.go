// Package supply coordinates the worker's trusted source intake.
package supply

import (
	"context"
	"errors"
	"strings"

	domain "github.com/codename-dev/codename/internal/domain/supply"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

type Webhooks struct {
	Secret func(context.Context, ports.ID, ports.ID) (secretvalue.Value, error)
	Head   func(context.Context, GitHubBranch) (PolledHead, error)
	Admit  func(context.Context, ports.GitHubHeadObservation) error
}

func (w Webhooks) Verify(ctx context.Context, item ports.QueuedGitHubDelivery, duplicate func(context.Context) (bool, error)) (bool, error) {
	if w.Secret == nil || w.Head == nil || w.Admit == nil || duplicate == nil {
		return false, errcode.REQ006
	}
	key, err := w.Secret(ctx, item.Organization, item.Secret)
	if err != nil {
		return false, err
	}
	defer key.Destroy()
	receipt := domain.WebhookReceipt{ID: item.Delivery.DeliveryID.String(), Event: item.Delivery.Event,
		Signature: item.Delivery.Signature, Body: item.Delivery.Body, ReceivedAt: item.ReceivedAt}
	if receipt.Event == "ping" {
		if !domain.VerifyGitHubPing(receipt, key) {
			return false, nil
		}
		repeated, err := duplicate(ctx)
		return !repeated, err
	}
	branch := item.Branch
	if !strings.HasPrefix(branch, "refs/heads/") {
		branch = "refs/heads/" + branch
	}
	hook := domain.GitHubHook{
		Source: ports.SourceConnectionRef(item.Source), RepositoryID: item.Repository, InstallationID: item.Installation,
		Ref: ports.ApprovedGitRef(branch),
	}
	var observed PolledHead
	resolve := func(ctx context.Context, hook domain.GitHubHook) (string, error) {
		var err error
		observed, err = w.Head(ctx, GitHubBranch{Organization: item.Organization, Hook: hook})
		if err != nil {
			return "", err
		}
		if observed.NotModified || observed.LookupStartedAt.IsZero() {
			return "", errcode.RUN002
		}
		return observed.Commit, nil
	}
	err = domain.AcceptGitHubPush(ctx, domain.PushInbox(webhookDuplicate{duplicate}), hook, receipt, key, resolve, func(ctx context.Context, revision ports.SourceRevision) error {
		return w.Admit(ctx, ports.GitHubHeadObservation{Organization: item.Organization, Delivery: item.Delivery.DeliveryID, Revision: revision, LookupStartedAt: observed.LookupStartedAt})
	})
	if errors.Is(err, domain.ErrDelivery) || errors.Is(err, domain.ErrReplay) {
		return false, nil
	}
	return err == nil, err
}

type webhookDuplicate struct {
	lookup func(context.Context) (bool, error)
}

func (w webhookDuplicate) AcceptPush(ctx context.Context, _ ports.VerifiedDelivery, accept func(context.Context) error) (bool, error) {
	repeated, err := w.lookup(ctx)
	if repeated || err != nil {
		return false, err
	}
	err = accept(ctx)
	return err == nil, err
}
