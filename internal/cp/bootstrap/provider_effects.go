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

func (m IssuedMaterial) readApproval(ctx context.Context, step ports.ApprovedStepRef, target ports.ID, account ports.ProviderAccountRef, purpose ports.SecretPurpose) (ports.ApprovedProviderMaterial, error) {
	if m.Keys == nil || m.Intake == nil || m.Approval == nil || target == (ports.ID{}) {
		return ports.ApprovedProviderMaterial{}, errcode.SECRET001
	}
	approved, err := m.Approval(ctx, step)
	if err != nil {
		return ports.ApprovedProviderMaterial{}, err
	}
	if approved.Step != step || approved.Target != target || approved.Account != account || approved.Version.Purpose != purpose {
		return ports.ApprovedProviderMaterial{}, errcode.SECRET001
	}
	return approved, nil
}

func (m IssuedMaterial) Connector(tunnel *cloudflare.Tunnel, target ports.ID, ref ports.ProviderTunnelRef) providers.Effect {
	return func(ctx context.Context, step ports.ApprovedStepRef) error {
		if tunnel == nil {
			return errcode.SECRET001
		}
		approved, err := m.readApproval(ctx, step, target, tunnel.AccountRef(), "connector")
		if err != nil || approved.Recorded {
			return err
		}
		return providerCallResult(approved, m.connectorToken(ports.WithProviderSend(ctx, approved.CheckSend), tunnel, ref, approved))
	}
}

func (m IssuedMaterial) connectorToken(ctx context.Context, tunnel *cloudflare.Tunnel, ref ports.ProviderTunnelRef, approved ports.ApprovedProviderMaterial) error {
	accept := func(value secretvalue.Value) error {
		_, err := m.Keys.SealIssued(ctx, approved, value, m.Intake)
		return err
	}
	if approved.Reissued {
		return tunnel.ReissueConnector(ctx, ref, accept)
	}
	return tunnel.WithConnectorToken(ctx, ref, accept)
}

func (m IssuedMaterial) Tailnet(client *tailscale.Client, node ports.ID, tags ports.TagSet) providers.Effect {
	return func(ctx context.Context, step ports.ApprovedStepRef) error {
		if client == nil {
			return errcode.SECRET001
		}
		approved, err := m.readApproval(ctx, step, node, client.AccountRef(), "tailnet-join")
		if err != nil || approved.Recorded {
			return err
		}
		ctx = ports.WithProviderSend(ctx, approved.CheckSend)
		ref := ports.EnrollmentRef{OperationID: step.Key.OperationID, NodeID: node}
		expires := approved.ExpiresAt
		started := approved.AttemptStartedAt
		if started.IsZero() {
			started = time.Now()
		}
		if limit := started.Add(10 * time.Minute); expires.After(limit) {
			expires = limit
		}
		join, key, err := client.Issue(ctx, ref, tags, expires)
		if err != nil {
			if key != (tailscale.KeyBinding{}) {
				err = unconfirmedTailnet{}
			}
			return providerCallResult(approved, err)
		}
		err = providerpolicy.Handoff(ctx, func(ctx context.Context) error {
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
		var joined interface{ Unwrap() []error }
		if errors.As(err, &joined) {
			err = unconfirmedTailnet{}
		}
		return providerCallResult(approved, err)
	}
}

type unconfirmedTailnet struct{}

func (unconfirmedTailnet) Error() string        { return errcode.PROVIDER002.Error() }
func (unconfirmedTailnet) OutcomeUnknown() bool { return true }

func (m IssuedMaterial) RotateConnector(client *cloudflare.Client, target ports.ID, binding cloudflare.TunnelBinding) providers.Effect {
	return func(ctx context.Context, step ports.ApprovedStepRef) error {
		if client == nil || binding.Ref == "" {
			return errcode.SECRET001
		}
		approved, err := m.readApproval(ctx, step, target, client.AccountRef(), "connector")
		if err != nil || approved.Recorded {
			return err
		}
		if approved.Step.Fence.Attempt > providerpolicy.MaxConnectorAttempts {
			return unconfirmedTunnel{}
		}
		ctx = ports.WithProviderSend(ctx, approved.CheckSend)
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
			return providerCallResult(approved, unconfirmedTunnel{})
		}
		return err
	}
}

func providerCallResult(approved ports.ApprovedProviderMaterial, err error) error {
	var unknown interface{ OutcomeUnknown() bool }
	if approved.AttemptStartedAt.IsZero() || !errors.As(err, &unknown) || !unknown.OutcomeUnknown() {
		return err
	}
	at := approved.AttemptStartedAt
	switch approved.Version.Purpose {
	case "connector":
		at = at.Add(providerpolicy.ConnectorRetryDelay(approved.Step.Fence.Attempt))
	case "tailnet-join":
		at = at.Add(11 * time.Minute)
	default:
		return err
	}
	if !at.Before(approved.ExpiresAt) {
		return err
	}
	return ports.ProviderMaterialRetry{At: at}
}

func rotationSecret() secretvalue.Value {
	var raw [32]byte
	defer clear(raw[:])
	rand.Read(raw[:])
	return secretvalue.New(raw[:])
}
