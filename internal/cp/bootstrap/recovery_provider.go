package bootstrap

import (
	"context"
	"encoding/json/v2"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/adapters/tailscale"
	"github.com/codename-dev/codename/internal/cp/worker/providers"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

type RecoveryProviderRuntime struct {
	Keys   func() (*secrets.StorageKeyring, error)
	Egress ports.Egress
}

type providerResolver = func(context.Context, ports.DispatchNotice, ports.ProviderMaterialIntake, ports.ProviderMaterialApproval) (providers.Effect, error)

func (r RecoveryProviderRuntime) resolve(store *postgres.Store, config WorkerConfig, next providerResolver) providerResolver {
	return func(ctx context.Context, notice ports.DispatchNotice, intake ports.ProviderMaterialIntake,
		approve ports.ProviderMaterialApproval) (providers.Effect, error) {
		key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID,
			TrustGeneration: notice.TrustGeneration, Step: notice.Step, HolderID: ports.ID(config.Principal)}
		job, found, err := store.RecoveryProviderWork(ctx, key)
		if err != nil {
			return nil, err
		}
		if !found {
			if next != nil {
				return next(ctx, notice, intake, approve)
			}
			return nil, nil
		}
		return func(ctx context.Context, step ports.ApprovedStepRef) error {
			return r.execute(ctx, store, config.Installation, job, step, intake, approve)
		}, nil
	}
}

func (r RecoveryProviderRuntime) execute(ctx context.Context, store *postgres.Store, installation ports.ID, previous postgres.RecoveryProviderWork,
	step ports.ApprovedStepRef, intake ports.ProviderMaterialIntake, approve ports.ProviderMaterialApproval) error {
	if r.Keys == nil || r.Egress == nil {
		return errcode.PROVIDER001
	}
	loaded, _, err := store.RecoveryProviderWork(ctx, step.Key)
	if err != nil || loaded.Account != previous.Account || loaded.Target != previous.Target {
		return errcode.PROVIDER001
	}
	keys, err := r.Keys()
	if err != nil {
		return err
	}
	scope := model.ScopeRef{InstallationID: installation, OrganizationID: step.Key.OrganizationID}
	material := IssuedMaterial{Keys: keys, Intake: intake, Approval: approve}
	return keys.WithRecoveryProviderCredential(scope, loaded.Credential, loaded.Payload, func(credential secretvalue.Value) error {
		return r.reissue(ctx, installation, loaded, material, step, credential)
	})
}

func (r RecoveryProviderRuntime) reissue(ctx context.Context, install ports.ID, task postgres.RecoveryProviderWork,
	material IssuedMaterial, step ports.ApprovedStepRef, credential secretvalue.Value) error {
	account := ports.ProviderAccountRef(task.Account)
	if task.Purpose == "connector" {
		client, err := cloudflare.New(r.Egress, cloudflare.Scope{InstallationID: install, Account: account, AccountID: task.AccountName}, credential)
		if err != nil {
			return err
		}
		ref := ports.ProviderTunnelRef(task.Remote.String())
		tunnel, err := client.Tunnel(cloudflare.TunnelBinding{Ref: ref, Group: ports.PlacementGroupRef(task.Group),
			Owner: ports.OwnerProof{InstallationID: install, Marker: task.Target.String()}}, cloudflare.Rotation{})
		if err != nil {
			return err
		}
		return reissueRecoveryConnector(ctx, task, material, step, tunnel, ref)
	}
	return r.reissueRecoveryTailnet(ctx, task, material, step, credential)
}

func reissueRecoveryConnector(ctx context.Context, task postgres.RecoveryProviderWork, material IssuedMaterial,
	step ports.ApprovedStepRef, tunnel *cloudflare.Tunnel, ref ports.ProviderTunnelRef) error {
	approved, err := material.readApproval(ctx, step, task.Target, tunnel.AccountRef(), "connector")
	if err != nil || approved.Recorded {
		return err
	}
	if _, err := tunnel.CheckAccess(ctx, ports.ProviderAccountRef(task.Account)); err != nil {
		return err
	}
	return providerCallResult(approved, tunnel.ReissueConnector(ports.WithProviderSend(ctx, approved.CheckSend), ref, func(value secretvalue.Value) error {
		_, err := material.Keys.SealIssued(ctx, approved, value, material.Intake)
		return err
	}))
}

func (r RecoveryProviderRuntime) reissueRecoveryTailnet(ctx context.Context, task postgres.RecoveryProviderWork,
	material IssuedMaterial, step ports.ApprovedStepRef, credential secretvalue.Value) error {
	return credential.Reveal(func(raw []byte) error {
		var oauth struct {
			ClientID     string `json:"clientId"`
			ClientSecret string `json:"clientSecret"`
		}
		if json.Unmarshal(raw, &oauth, json.RejectUnknownMembers(true)) != nil || oauth.ClientSecret == "" || oauth.ClientID == "" {
			return errcode.SECRET001
		}
		secret := secretvalue.New([]byte(oauth.ClientSecret))
		defer secret.Destroy()
		account := ports.ProviderAccountRef(task.Account)
		client, err := tailscale.New(r.Egress, tailscale.Scope{Account: account, Tailnet: task.AccountName, ClientID: oauth.ClientID}, secret)
		if err != nil {
			return err
		}
		tags := ports.TagSet{"tag:codename-server"}
		if _, err := client.CheckAccess(ctx, account, tags); err != nil {
			return err
		}
		return material.Tailnet(client, task.Target, tags)(ctx, step)
	})
}
