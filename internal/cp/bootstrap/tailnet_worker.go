package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type TailnetWorkerDependencies struct {
	currentKeys func() *secrets.StorageKeyring
	Keys        *secrets.StorageKeyring
	Egress      ports.Egress
	Materials   ports.ProviderMaterialIntake
}

type TailnetWorker struct {
	Store        *postgres.Store
	Installation ports.ID
	Holder       ports.ID
	Next         ports.DispatchHandler
	TailnetWorkerDependencies
}

func (w TailnetWorker) Handle(ctx context.Context, notice ports.DispatchNotice) error {
	if w.currentKeys != nil {
		w.Keys = w.currentKeys()
	}
	key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID,
		Step: notice.Step, TrustGeneration: notice.TrustGeneration, HolderID: w.Holder}
	state, err := w.Store.TailnetWorkStep(ctx, key)
	if err != nil {
		return err
	}
	if !state.Found {
		if w.Next == nil {
			return errcode.WORK001
		}
		return w.Next(ctx, notice)
	}
	if state.Complete {
		return nil
	}
	if state.RetryAfter > 0 {
		return postgres.TailnetRetry(state.RetryAfter)
	}
	if w.Keys == nil || w.Materials == nil || w.Egress == nil {
		return errcode.SECRET001
	}
	if err := w.Store.EnsureStep(ctx, key, state.Digest, ports.ID{}, ports.ID{}); err != nil {
		return err
	}
	lease, err := w.Store.Acquire(ctx, key)
	if err != nil {
		return err
	}
	return w.issue(ctx, lease)
}

func (w TailnetWorker) issue(ctx context.Context, lease ports.LeaseFence) error {
	bounded, cancel := context.WithDeadline(ctx, lease.ExpiresAt)
	defer cancel()
	task, ready, err := w.Store.BeginTailnetWork(bounded, lease)
	if err != nil || !ready {
		return err
	}
	bounded = ports.WithProviderSend(bounded, task.CheckSend)
	scope := model.ScopeRef{InstallationID: w.Installation, OrganizationID: lease.Key.OrganizationID}
	step := ports.ApprovedStepRef{Key: lease.Key, Fence: lease}
	var effectErr error
	err = w.Keys.WithProviderVersion(scope, task.Credential, task.Payload, func(value secretvalue.Value) error {
		effectErr = w.issueWithCredential(bounded, step, task, value)
		return nil
	})
	err = errors.Join(err, effectErr)
	var delayed ports.ProviderMaterialRetry
	if errors.As(err, &delayed) {
		if err := w.Store.CompleteTailnetWork(ctx, lease, runtime.OutcomeUnknown); err != nil {
			return err
		}
		return delayed
	}
	outcome, retry := tunnelOutcome(err)
	if retry {
		if clearErr := w.Store.ClearProviderAttempt(ctx, lease); clearErr != nil {
			return clearErr
		}
		return err
	}
	if err := w.Store.CompleteTailnetWork(bounded, lease, outcome); err != nil {
		return err
	}
	if outcome == runtime.OutcomeUnknown {
		return postgres.TailnetRetry(11 * time.Minute)
	}
	return nil
}

func (w TailnetWorker) issueWithCredential(ctx context.Context, step ports.ApprovedStepRef,
	task postgres.TailnetWork, value secretvalue.Value) error {
	client, closeClient, err := tailnetClient(w.Egress, ports.ProviderAccountRef(task.Account), task.Tailnet, value)
	if err != nil {
		return err
	}
	defer closeClient()
	issued := IssuedMaterial{Keys: w.Keys, Intake: w.Materials,
		Approval: func(ctx context.Context, step ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
			return w.Store.ReadProviderMaterialApproval(ctx, w.Installation, step)
		}}
	return issued.Tailnet(client, task.Server, ports.TagSet{"tag:codename-server"})(ctx, step)
}

type tailnetCredential struct {
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
}

func decodeTailnetCredential(raw []byte) (tailnetCredential, error) {
	var credential tailnetCredential
	if json.Unmarshal(raw, &credential) != nil || credential.ClientID == "" || credential.ClientSecret == "" {
		return tailnetCredential{}, errcode.SECRET001
	}
	return credential, nil
}

// Redeem is only exposed on the authenticated API-to-worker claim socket.
func (w TailnetWorker) Redeem(ctx context.Context, grant ports.TailnetJoinAdmission) (secretvalue.Value, time.Time, error) {
	if w.currentKeys != nil {
		w.Keys = w.currentKeys()
	}
	var result secretvalue.Value
	if w.Keys == nil {
		return result, time.Time{}, errcode.SECRET001
	}
	sealed, err := w.Store.TakeTailnetJoin(ctx, grant)
	if err != nil {
		return result, time.Time{}, err
	}
	scope := model.ScopeRef{InstallationID: w.Installation, OrganizationID: grant.Organization}
	err = w.Keys.WithProviderVersion(scope, sealed.Version, sealed.Payload, func(key secretvalue.Value) error {
		return key.Reveal(func(raw []byte) error {
			if len(raw) == 0 || len(raw) > 1024 {
				return errcode.SECRET001
			}
			result = secretvalue.New(raw)
			return nil
		})
	})
	return result, sealed.Expires, err
}
