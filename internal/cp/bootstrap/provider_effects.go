package bootstrap

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/adapters/tailscale"
	"github.com/codename-dev/codename/internal/cp/worker/providers"
	providerpolicy "github.com/codename-dev/codename/internal/domain/providers"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type IssuedMaterial struct {
	Keys     *secrets.StorageKeyring
	Intake   ports.ProviderMaterialIntake
	Approval ports.ProviderMaterialApproval
}

func (m IssuedMaterial) readApproval(ctx context.Context, step ports.ApprovedStepRef, target ports.ID, purpose ports.SecretPurpose) (ports.ApprovedProviderMaterial, error) {
	if m.Keys == nil || m.Intake == nil || m.Approval == nil || target == (ports.ID{}) {
		return ports.ApprovedProviderMaterial{}, errcode.SECRET001
	}
	approved, err := m.Approval(ctx, step)
	if err != nil {
		return ports.ApprovedProviderMaterial{}, err
	}
	if approved.Step != step || approved.Target != target || approved.Version.Purpose != purpose {
		return ports.ApprovedProviderMaterial{}, errcode.SECRET001
	}
	return approved, nil
}

func (m IssuedMaterial) Connector(tunnel *cloudflare.Tunnel, target ports.ID, ref ports.ProviderTunnelRef) providers.Effect {
	return func(ctx context.Context, step ports.ApprovedStepRef) error {
		if tunnel == nil {
			return errcode.SECRET001
		}
		approved, err := m.readApproval(ctx, step, target, "connector")
		if err != nil || approved.Recorded {
			return err
		}
		return tunnel.WithConnectorToken(ctx, ref, func(value secretvalue.Value) error {
			_, err := m.Keys.SealIssued(ctx, approved, value, m.Intake)
			return err
		})
	}
}

func (m IssuedMaterial) Tailnet(client *tailscale.Client, node ports.ID, tags ports.TagSet) providers.Effect {
	return func(ctx context.Context, step ports.ApprovedStepRef) error {
		if client == nil {
			return errcode.SECRET001
		}
		approved, err := m.readApproval(ctx, step, node, "tailnet-join")
		if err != nil || approved.Recorded {
			return err
		}
		// A retry must have a fresh attempt committed after the earlier key expired.
		if step.Fence.Attempt != 1 && approved.ProviderAttempt != step.Fence.Attempt {
			return cpipc.UnconfirmedAcceptance{}
		}
		ref := ports.EnrollmentRef{OperationID: step.Key.OperationID, NodeID: node}
		join, key, err := client.Issue(ctx, ref, tags, approved.ExpiresAt)
		if err != nil {
			return err
		}
		return providerpolicy.Handoff(ctx, func(ctx context.Context) error {
			var value secretvalue.Value
			err := join.Consume(ref, func(raw []byte) error {
				value = secretvalue.New(raw)
				return nil
			})
			if err != nil {
				return err
			}
			_, err = m.Keys.SealIssued(ctx, approved, value, m.Intake)
			return err
		}, func(ctx context.Context) error {
			return client.Revoke(ctx, ref, key)
		})
	}
}

func (m IssuedMaterial) RotateConnector(client *cloudflare.Client, target ports.ID, binding cloudflare.TunnelBinding) providers.Effect {
	return func(ctx context.Context, step ports.ApprovedStepRef) error {
		if client == nil || binding.Ref == "" {
			return errcode.SECRET001
		}
		approved, err := m.readApproval(ctx, step, target, "connector")
		if err != nil || approved.Recorded {
			return err
		}
		secret := rotationSecret()
		defer secret.Destroy()
		previous := approved.Version
		previous.VersionID = approved.Previous
		var unconfirmedAcceptance bool
		tunnel, err := client.Tunnel(binding, cloudflare.Rotation{
			Step: step, Previous: previous, Secret: secret,
			Accept: func(ctx context.Context, _ ports.ApprovedStepRef, value secretvalue.Value) (ports.SecretVersionRef, error) {
				version, err := m.Keys.SealIssued(ctx, approved, value, m.Intake)
				unconfirmedAcceptance = errors.Is(err, cpipc.UnconfirmedAcceptance{})
				return version, err
			},
		})
		if err != nil {
			return err
		}
		_, err = tunnel.Rotate(ctx, binding.Ref, step)
		if unconfirmedAcceptance || (errors.Is(err, errcode.TUN001) && unknownProviderOutcome(err)) {
			return connectorRotationRetry{}
		}
		return err
	}
}

func rotationSecret() secretvalue.Value {
	var raw [32]byte
	defer clear(raw[:])
	rand.Read(raw[:])
	return secretvalue.New(raw[:])
}

type connectorRotationRetry struct{}

func (connectorRotationRetry) Error() string             { return "connector rotation awaiting reissue" }
func (connectorRotationRetry) RetryAfter() time.Duration { return time.Second }
func (connectorRotationRetry) Retryable() bool           { return true }
