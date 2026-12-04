package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/adapters/tailscale"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type AccountActivation func(context.Context, ports.ApprovedStepRef, ports.ProviderAccountEvidence) error

type ProviderAccountWorker struct {
	currentKeys          func() *secrets.StorageKeyring
	Store                *postgres.Store
	Installation, Holder ports.ID
	Keys                 *secrets.StorageKeyring
	Egress               ports.Egress
	Activate             AccountActivation
	Next                 ports.DispatchHandler
}

func (w ProviderAccountWorker) Handle(ctx context.Context, notice ports.DispatchNotice) error {
	if w.currentKeys != nil {
		w.Keys = w.currentKeys()
	}
	key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID,
		Step: notice.Step, TrustGeneration: notice.TrustGeneration, HolderID: w.Holder}
	digest, found, terminal, err := w.Store.ProviderAccountStep(ctx, key)
	if err != nil || terminal {
		return err
	}
	if !found {
		if w.Next == nil {
			return errcode.WORK001
		}
		return w.Next(ctx, notice)
	}
	if w.Keys == nil || w.Egress == nil || w.Activate == nil {
		return edgeWorkerPending{}
	}
	if err := w.Store.EnsureStep(ctx, key, digest, ports.ID{}, ports.ID{}); err != nil {
		return err
	}
	lease, err := w.Store.Acquire(ctx, key)
	if err != nil {
		return err
	}
	return w.verify(ctx, lease)
}

func (w ProviderAccountWorker) verify(ctx context.Context, lease ports.LeaseFence) error {
	ctx, cancel := context.WithDeadline(ctx, lease.ExpiresAt)
	defer cancel()
	task, ready, err := w.Store.BeginProviderAccountVerification(ctx, lease)
	if err != nil || !ready {
		return err
	}
	if task.Outcome == "" {
		step := ports.ApprovedStepRef{Key: lease.Key, Fence: lease}
		evidence, checkErr := w.check(ctx, step, task)
		if checkErr != nil {
			return w.retryCheck(ctx, lease, checkErr)
		}
		if err := w.Activate(ctx, step, evidence); err != nil {
			// The commit may have succeeded before the response was lost.
			// The next lease also inspects committed evidence before checking the provider.
			if w.Store.CompleteProviderAccount(ctx, lease) == nil {
				return nil
			}
			return w.retryCheck(ctx, lease, accountActivationPending{})
		}
	}
	return w.Store.CompleteProviderAccount(ctx, lease)
}

func (w ProviderAccountWorker) check(ctx context.Context, step ports.ApprovedStepRef, task postgres.ProviderAccountWork) (ports.ProviderAccountEvidence, error) {
	var zones map[string]string
	var checkErr error
	scope := model.ScopeRef{InstallationID: w.Installation, OrganizationID: step.Key.OrganizationID}
	w.Egress = providerVerificationEgress{Egress: w.Egress, store: w.Store, scope: scope, account: work.ID(task.Account)}
	keyErr := w.Keys.WithProviderVersion(scope, task.Credential, task.Payload, func(value secretvalue.Value) error {
		zones, checkErr = w.checkWithCredential(ctx, task, value)
		return nil
	})
	switch {
	case keyErr != nil, errors.Is(checkErr, errcode.PROVIDER001), errors.Is(checkErr, errcode.REQ006), errors.Is(checkErr, errcode.SECRET001):
		return ports.ProviderAccountEvidence{Outcome: ports.ProviderAccountRejected}, nil
	case checkErr != nil:
		return ports.ProviderAccountEvidence{}, checkErr
	default:
		return ports.ProviderAccountEvidence{Outcome: ports.ProviderAccountVerified, Zones: zones}, nil
	}
}

const maxAccountCheckAttempts = 5

type accountCheckDelay time.Duration

func (accountCheckDelay) Error() string               { return errcode.PROVIDER002.Error() }
func (d accountCheckDelay) RetryAfter() time.Duration { return time.Duration(d) }

type accountActivationPending struct{}

func (accountActivationPending) Error() string   { return errcode.PROVIDER002.Error() }
func (accountActivationPending) Retryable() bool { return true }

func (w ProviderAccountWorker) retryCheck(ctx context.Context, lease ports.LeaseFence, checkErr error) error {
	delay := time.Second << min(lease.Attempt-1, maxAccountCheckAttempts-1)
	var retryAfter interface{ RetryAfter() time.Duration }
	if errors.As(checkErr, &retryAfter) {
		delay = max(delay, retryAfter.RetryAfter())
	}
	if !retryableProviderFailure(checkErr) || lease.Attempt >= maxAccountCheckAttempts || delay > 15*time.Minute {
		return w.Store.FailProviderAccountCheck(ctx, lease)
	}
	if err := w.Store.ReleaseLocalStep(ctx, lease); err != nil {
		return err
	}
	return accountCheckDelay(delay)
}

func (w ProviderAccountWorker) checkWithCredential(ctx context.Context, task postgres.ProviderAccountWork, value secretvalue.Value) (map[string]string, error) {
	if task.Provider == "cloudflare" {
		client, err := cloudflare.New(w.Egress, cloudflare.Scope{InstallationID: w.Installation, Account: task.Account, AccountID: task.ExternalID}, value)
		if err != nil {
			return nil, err
		}
		return client.VerifyAccountScope(ctx, task.Zones)
	}
	client, closeClient, err := tailnetClient(w.Egress, task.Account, task.ExternalID, value)
	if err != nil {
		return nil, err
	}
	defer closeClient()
	_, err = client.CheckAccess(ctx, task.Account, ports.TagSet(task.Tags))
	return nil, err
}

// tailnetClient opens the OAuth client with the account-scoped credential.
func tailnetClient(outbound ports.Egress, account ports.ProviderAccountRef, externalID string, value secretvalue.Value) (*tailscale.Client, func(), error) {
	var client *tailscale.Client
	var secret secretvalue.Value
	err := value.Reveal(func(raw []byte) error {
		credentials, err := decodeTailnetCredential(raw)
		if err != nil {
			return err
		}
		secret = secretvalue.New([]byte(credentials.ClientSecret))
		client, err = tailscale.New(outbound, tailscale.Scope{Account: account, Tailnet: externalID, ClientID: credentials.ClientID}, secret)
		return err
	})
	if err != nil {
		secret.Destroy()
		return nil, nil, err
	}
	return client, secret.Destroy, nil
}

type providerVerificationEgress struct {
	ports.Egress
	store   *postgres.Store
	scope   model.ScopeRef
	account work.ID
}

func (e providerVerificationEgress) Do(ctx context.Context, target ports.ApprovedDestination, request ports.BoundedRequest) (ports.BoundedResponse, error) {
	if err := e.store.CheckProviderNotRevoked(ctx, e.scope.InstallationID, e.scope.OrganizationID, e.account); err != nil {
		return ports.BoundedResponse{}, err
	}
	return e.Egress.Do(ctx, target, request)
}
