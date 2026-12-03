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
		approved, err := m.readApproval(ctx, step, node, client.AccountRef(), "tailnet-join")
		if err != nil || approved.Recorded {
			return err
		}
		return m.issueTailnet(ctx, client, tags, approved)
	}
}

func (m IssuedMaterial) issueTailnet(ctx context.Context, client *tailscale.Client, tags ports.TagSet, approved ports.ApprovedProviderMaterial) error {
	attempt := approved.TailnetAttempt
	if attempt == nil {
		return errcode.SECRET001
	}
	expires := time.Now().Add(10 * time.Minute)
	if approved.ExpiresAt.Before(expires) {
		expires = approved.ExpiresAt
	}
	if time.Until(expires) < time.Second {
		return errcode.REQ006
	}
	if err := attempt.Begin(ctx); err != nil {
		return err
	}
	ref := ports.EnrollmentRef{OperationID: approved.Step.Key.OperationID, NodeID: approved.Target}
	join, key, err := client.Issue(ctx, ref, tags, expires)
	if err != nil {
		if failure, ok := errors.AsType[*tailscale.Failure](err); ok {
			// A joined error can include failure to revoke an already minted key.
			_, joined := errors.AsType[interface {
				error
				Unwrap() []error
			}](err)
			return tailnetIssueFailure(ctx, attempt, err, failure.OutcomeUnknown() || joined)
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
		approved, err := m.readApproval(ctx, step, target, client.AccountRef(), "connector")
		if err != nil || approved.Recorded {
			return err
		}
		replacement := secret
		if step.Fence.Attempt > 1 {
			var raw [32]byte
			rand.Read(raw[:])
			replacement = secretvalue.New(raw[:])
			clear(raw[:])
			defer replacement.Destroy()
		}
		previous := approved.Version
		previous.VersionID = approved.Previous
		var unconfirmedAcceptance bool
		tunnel, err := client.Tunnel(binding, cloudflare.Rotation{
			Step: step, Previous: previous, Secret: replacement,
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
		var unknown interface{ OutcomeUnknown() bool }
		if unconfirmedAcceptance || (errors.Is(err, errcode.TUN001) && errors.As(err, &unknown) && unknown.OutcomeUnknown()) {
			return connectorRotationRetry{}
		}
		return err
	}
}

type connectorRotationRetry struct{}

func (connectorRotationRetry) Error() string             { return "connector rotation awaiting reissue" }
func (connectorRotationRetry) RetryAfter() time.Duration { return time.Second }
