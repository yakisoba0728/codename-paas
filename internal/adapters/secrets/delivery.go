package secrets

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"sync"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type DeliveryGrant struct {
	Work                 work.WorkKey
	Scope                model.ScopeRef
	Agent                ports.AgentRef
	Version              ports.SecretVersionRef
	Payload              Ciphertext
	EnrollmentGeneration work.Generation
	ApprovedKeyID        ports.Digest
	CurrentPublicKey     [32]byte
}

type ProviderGrant struct {
	Action  ports.VerifiedProviderAction
	Scope   model.ScopeRef
	Payload Ciphertext
}

// DeliveryRows resolves current authorization and unrevoked versions. WithTarget
// holds the node/key fence against rotation and revocation for the callback.
// WithProvider checks account ownership, operation/fence, version and purpose.
type DeliveryRows interface {
	WithTarget(context.Context, ports.ApprovedStepRef, ports.SecretVersionRef, ports.AgentRef, func(DeliveryGrant) error) error
	WithProvider(context.Context, ports.VerifiedProviderAction, func(ProviderGrant) error) error
}

// BindingEncoder encodes canonical codename.agent.v1.SecretDeliveryBinding.
type BindingEncoder func(work.WorkKey, work.ID, work.Generation, work.Digest, work.ID, work.ID, string) ([]byte, error)

type Delivery struct {
	rows   DeliveryRows
	keys   *StorageKeyring
	encode BindingEncoder
}

var _ ports.SecretDelivery = (*Delivery)(nil)

func NewDelivery(rows DeliveryRows, keys *StorageKeyring, encode BindingEncoder) (*Delivery, error) {
	if rows == nil || keys == nil || encode == nil {
		return nil, ErrBinding
	}
	return &Delivery{rows: rows, keys: keys, encode: encode}, nil
}

func (d *Delivery) SealForTarget(ctx context.Context, step ports.ApprovedStepRef, ref ports.SecretVersionRef, agent ports.AgentRef) (ports.SealedValue, error) {
	var result ports.SealedValue
	err := d.WithSealedTarget(ctx, step, ref, agent, func(sealed ports.SealedValue) error {
		result = sealed
		return nil
	})
	if err != nil {
		return ports.SealedValue{}, err
	}
	return result, nil
}

// WithSealedTarget lets the signer record a signature under the current-key fence.
// The caller publishes the result only after the guarded transaction commits.
func (d *Delivery) WithSealedTarget(ctx context.Context, step ports.ApprovedStepRef, ref ports.SecretVersionRef, agent ports.AgentRef, accept func(ports.SealedValue) error) error {
	if !validStep(step) || !validVersion(ref) || agent == (ports.AgentRef{}) || accept == nil {
		return ErrBinding
	}
	var accepted bool
	err := d.rows.WithTarget(ctx, step, ref, agent, func(grant DeliveryGrant) error {
		sealed, err := d.sealTarget(step, ref, agent, grant)
		if err != nil {
			return err
		}
		if err := accept(sealed); err != nil {
			return ErrSink
		}
		accepted = true
		return nil
	})
	if err != nil || !accepted {
		return ErrBinding
	}
	return nil
}

func (d *Delivery) sealTarget(step ports.ApprovedStepRef, ref ports.SecretVersionRef, agent ports.AgentRef, grant DeliveryGrant) (ports.SealedValue, error) {
	keyID := sha256.Sum256(grant.CurrentPublicKey[:])
	if !grant.matches(step, ref, agent) || keyID != grant.ApprovedKeyID || grant.CurrentPublicKey == ([32]byte{}) {
		return ports.SealedValue{}, ErrBinding
	}
	recipient, err := x25519Recipient(grant.CurrentPublicKey)
	if err != nil {
		return ports.SealedValue{}, err
	}
	header, err := d.encode(grant.Work, work.ID(agent), grant.EnrollmentGeneration, keyID, ref.SecretID, ref.VersionID, string(ref.Purpose))
	if err != nil || len(header) == 0 || len(header) > 1024 {
		return ports.SealedValue{}, ErrBinding
	}
	value, err := decryptStorage(d.keys, ref.Purpose, versionContext(grant.Scope, ref), grant.Payload)
	if err != nil {
		return ports.SealedValue{}, err
	}
	defer value.Destroy()
	var data []byte
	if err := value.Reveal(func(raw []byte) error {
		var sealErr error
		data, sealErr = seal(recipient, header, raw)
		return sealErr
	}); err != nil {
		return ports.SealedValue{}, ErrSeal
	}
	return ports.SealedValue{KeyID: keyID, Ciphertext: data}, nil
}

func (g DeliveryGrant) matches(step ports.ApprovedStepRef, ref ports.SecretVersionRef, agent ports.AgentRef) bool {
	return g.Agent == agent && g.Version == ref && g.EnrollmentGeneration > 0 &&
		g.Work.OrganizationID == step.Key.OrganizationID && g.Work.OperationID == work.ID(step.Key.OperationID) &&
		g.Work.Step == step.Key.Step && g.Work.TargetID != (work.ID{}) &&
		g.Work.InstallationID == g.Scope.InstallationID && matchingScope(g.Scope, step)
}

func x25519Recipient(raw [32]byte) (*age.X25519Recipient, error) {
	key, err := ecdh.X25519().NewPublicKey(raw[:])
	if err != nil {
		return nil, ErrBinding
	}
	//lint:ignore SA1019 D-069 uses the registered X25519 wire key.
	//nolint:staticcheck // D-069 uses the registered X25519 wire key.
	encoded, err := plugin.EncodeX25519Recipient(key)
	if err != nil {
		return nil, ErrBinding
	}
	//lint:ignore SA1019 D-069 uses the registered X25519 wire key.
	//nolint:staticcheck // D-069 uses the registered X25519 wire key.
	recipient, err := age.ParseX25519Recipient(encoded)
	if err != nil {
		return nil, ErrBinding
	}
	return recipient, nil
}

func validStep(step ports.ApprovedStepRef) bool {
	return step.Key == step.Fence.Key && step.Key.OrganizationID != (ports.ID{}) &&
		step.Key.OperationID != (ports.OperationID{}) && step.Key.TrustGeneration > 0 &&
		step.Fence.Token > 0 && step.Fence.Attempt > 0 && step.Fence.WorkDigest != (ports.Digest{})
}

func matchingScope(scope model.ScopeRef, step ports.ApprovedStepRef) bool {
	return scope.InstallationID != (ports.ID{}) && scope.OrganizationID == step.Key.OrganizationID
}

func providerPurpose(purpose ports.SecretPurpose) bool {
	return purpose == "provider-cloudflare" || purpose == "provider-tailscale"
}

func (d *Delivery) WithProviderCredential(ctx context.Context, action ports.VerifiedProviderAction, use func(ports.CredentialSink) error) error {
	if !validStep(action.Step) || !validVersion(action.Secret) || !providerPurpose(action.Secret.Purpose) ||
		action.Account == (ports.ProviderAccountRef{}) || use == nil {
		return ErrBinding
	}
	var succeeded bool
	err := d.rows.WithProvider(ctx, action, func(grant ProviderGrant) error {
		if grant.Action != action || !matchingScope(grant.Scope, action.Step) {
			return ErrBinding
		}
		value, err := decryptStorage(d.keys, action.Secret.Purpose, versionContext(grant.Scope, action.Secret), grant.Payload)
		if err != nil {
			return err
		}
		defer value.Destroy()
		var lock sync.Mutex
		active, used := true, false
		defer func() {
			lock.Lock()
			active = false
			lock.Unlock()
		}()
		return safeSink(func() error {
			return use(func(sink func([]byte) error) error {
				lock.Lock()
				defer lock.Unlock()
				if !active || used || sink == nil {
					return ErrSink
				}
				used = true
				err := safeSink(func() error { return value.Reveal(sink) })
				succeeded = err == nil
				return err
			})
		})
	})
	if err != nil || !succeeded {
		return ErrSink
	}
	return nil
}

func safeSink(call func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrSink
		}
	}()
	if call() != nil {
		return ErrSink
	}
	return nil
}
