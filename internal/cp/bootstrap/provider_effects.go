package bootstrap

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/adapters/tailscale"
	"github.com/codename-dev/codename/internal/cp/worker/providers"
	providerpolicy "github.com/codename-dev/codename/internal/domain/providers"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type IssuedMaterial struct {
	Scope    model.ScopeRef
	Version  ports.SecretVersionRef
	Keys     *secrets.StorageKeyring
	Intake   ports.ProviderMaterialIntake
	Recorded func(context.Context, model.ScopeRef, ports.SecretVersionRef) (bool, error)
}

func (m IssuedMaterial) accept(ctx context.Context, step ports.ApprovedStepRef, value secretvalue.Value) (ports.SecretVersionRef, error) {
	return m.Keys.SealIssued(ctx, m.Scope, step, m.Version, value, m.Intake)
}

func (m IssuedMaterial) valid(purpose ports.SecretPurpose) bool {
	return m.Keys != nil && m.Intake != nil && m.Version.Purpose == purpose
}

func (m IssuedMaterial) Connector(tunnel *cloudflare.Tunnel, ref ports.ProviderTunnelRef) providers.Effect {
	return func(ctx context.Context, step ports.ApprovedStepRef) error {
		if tunnel == nil || !m.valid("connector") {
			return errcode.SECRET001
		}
		return tunnel.WithConnectorToken(ctx, ref, func(value secretvalue.Value) error {
			_, err := m.accept(ctx, step, value)
			return err
		})
	}
}

func (m IssuedMaterial) Tailnet(client *tailscale.Client, node ports.ID, tags ports.TagSet, expires time.Time) providers.Effect {
	return func(ctx context.Context, step ports.ApprovedStepRef) error {
		if client == nil || !m.valid("tailnet-join") || m.Recorded == nil {
			return errcode.SECRET001
		}
		done, err := m.Recorded(ctx, m.Scope, m.Version)
		if err != nil || done {
			return err
		}
		// A previous attempt may have minted a key that the provider cannot return again.
		if step.Fence.Attempt != 1 {
			return cpipc.UnconfirmedAcceptance{}
		}
		ref := ports.EnrollmentRef{OperationID: step.Key.OperationID, NodeID: node}
		join, key, err := client.Issue(ctx, ref, tags, expires)
		if err != nil {
			return err
		}
		return providerpolicy.Handoff(ctx, func(ctx context.Context) error {
			var payload ports.SealedProviderMaterial
			err := join.Consume(ref, func(raw []byte) error {
				value := secretvalue.New(raw)
				defer value.Destroy()
				var err error
				payload, err = m.Keys.SealProviderMaterial(m.Scope, m.Version, value)
				return err
			})
			if err != nil {
				return err
			}
			_, err = m.Intake.AcceptIssued(ctx, step, payload)
			return err
		}, func(ctx context.Context) error {
			return client.Revoke(ctx, ref, key)
		})
	}
}

func (m IssuedMaterial) RotateConnector(client *cloudflare.Client, binding cloudflare.TunnelBinding, previous ports.SecretVersionRef, secret secretvalue.Value) providers.Effect {
	return func(ctx context.Context, step ports.ApprovedStepRef) error {
		if client == nil || !m.valid("connector") || binding.Ref == "" {
			return errcode.SECRET001
		}
		tunnel, err := client.Tunnel(binding, cloudflare.Rotation{
			Step: step, Previous: previous, Secret: secret, Accept: m.accept,
		})
		if err != nil {
			return err
		}
		_, err = tunnel.Rotate(ctx, binding.Ref, step)
		return err
	}
}
