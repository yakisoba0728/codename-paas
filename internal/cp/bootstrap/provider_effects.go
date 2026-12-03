package bootstrap

import (
	"context"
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
		attempt := approved.TailnetAttempt
		if attempt == nil {
			return errcode.SECRET001
		}
		expires := minTime(approved.ExpiresAt, time.Now().Add(10*time.Minute))
		if time.Until(expires) < time.Second {
			return errcode.REQ006
		}
		if err := attempt.Begin(ctx); err != nil {
			return err
		}
		ref := ports.EnrollmentRef{OperationID: step.Key.OperationID, NodeID: node}
		join, key, err := client.Issue(ctx, ref, tags, expires)
		if err != nil {
			if failure, ok := err.(*tailscale.Failure); ok {
				return tailnetIssueFailure(ctx, attempt, err, failure.OutcomeUnknown())
			}
			return err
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
		if err != nil {
			// The key was issued. A commit acknowledgement can be lost even
			// when the approved version is already recorded.
			return tailnetIssueFailure(ctx, attempt, err, true)
		}
		return nil
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func tailnetIssueFailure(ctx context.Context, attempt ports.TailnetIssueAttempt, cause error, uncertain bool) error {
	if err := attempt.Failed(ctx, uncertain); err != nil {
		var wait interface{ RetryAfter() time.Duration }
		if errors.As(err, &wait) {
			return err
		}
		return errors.Join(cause, err)
	}
	return cause
}

func (m IssuedMaterial) RotateConnector(client *cloudflare.Client, target ports.ID, binding cloudflare.TunnelBinding, secret secretvalue.Value) providers.Effect {
	return func(ctx context.Context, step ports.ApprovedStepRef) error {
		if client == nil || binding.Ref == "" {
			return errcode.SECRET001
		}
		approved, err := m.readApproval(ctx, step, target, "connector")
		if err != nil || approved.Recorded {
			return err
		}
		previous := approved.Version
		previous.VersionID = approved.Previous
		tunnel, err := client.Tunnel(binding, cloudflare.Rotation{
			Step: step, Previous: previous, Secret: secret,
			Accept: func(ctx context.Context, _ ports.ApprovedStepRef, value secretvalue.Value) (ports.SecretVersionRef, error) {
				return m.Keys.SealIssued(ctx, approved, value, m.Intake)
			},
		})
		if err != nil {
			return err
		}
		_, err = tunnel.Rotate(ctx, binding.Ref, step)
		return err
	}
}
