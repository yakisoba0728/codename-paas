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
	Lookup GitHubLookup
}

// VerifyIngress checks the signed bytes before the API persists them.
func (w Webhooks) VerifyIngress(ctx context.Context, request ports.GitHubVerification) (bool, error) {
	if w.Secret == nil || request.Organization == (ports.ID{}) || request.Secret == (ports.ID{}) {
		return false, errcode.REQ006
	}
	key, err := w.Secret(ctx, request.Organization, request.Secret)
	if err != nil {
		return false, err
	}
	defer key.Destroy()
	defer clear(request.Delivery.Body)
	return domain.VerifyGitHubSignature(domain.WebhookReceipt{
		ID: request.Delivery.DeliveryID.String(), Event: request.Delivery.Event,
		Signature: request.Delivery.Signature, Body: request.Delivery.Body,
	}, key), nil
}

func (w Webhooks) Verify(ctx context.Context, item ports.QueuedGitHubDelivery, duplicate func(context.Context) (bool, error)) (bool, error) {
	if w.Secret == nil || duplicate == nil {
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
	reserve := func(ctx context.Context, _ ports.VerifiedDelivery, accept func(context.Context) error) (bool, error) {
		repeated, err := duplicate(ctx)
		if repeated || err != nil {
			return false, err
		}
		err = accept(ctx)
		return err == nil, err
	}
	err = domain.AcceptGitHubSignal(ctx, hook, receipt, key, reserve, func(ctx context.Context) error {
		return w.Lookup.Observe(ctx, GitHubBranch{Organization: item.Organization, Hook: hook}, item.Delivery.DeliveryID)
	})
	if errors.Is(err, domain.ErrDelivery) || errors.Is(err, domain.ErrReplay) {
		return false, nil
	}
	return err == nil, err
}
