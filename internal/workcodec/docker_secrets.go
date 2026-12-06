package workcodec

import (
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
)

func runtimeSecretReference(ref work.RuntimeSecret) *agentv1.SecretVersionRef {
	mode := agentv1.SecretDeliveryMode_SECRET_DELIVERY_MODE_FILE
	if ref.Compat {
		mode = agentv1.SecretDeliveryMode_SECRET_DELIVERY_MODE_COMPAT
	}
	return &agentv1.SecretVersionRef{Key: ref.Key, VersionId: ref.Version.String(), Purpose: work.RuntimeSecretPurpose, Delivery: mode}
}

func runtimeSecretVersion(raw *agentv1.SecretVersionRef) (work.RuntimeSecret, error) {
	version, err := work.ParseID(raw.GetVersionId())
	mode := raw.GetDelivery()
	if err != nil || version == (work.ID{}) || !work.ValidRuntimeSecretKey(raw.GetKey()) ||
		raw.GetPurpose() != work.RuntimeSecretPurpose ||
		mode != agentv1.SecretDeliveryMode_SECRET_DELIVERY_MODE_FILE &&
			mode != agentv1.SecretDeliveryMode_SECRET_DELIVERY_MODE_COMPAT {
		return work.RuntimeSecret{}, ErrWorkDenied
	}
	return work.RuntimeSecret{Key: raw.GetKey(), Version: version, Compat: mode == agentv1.SecretDeliveryMode_SECRET_DELIVERY_MODE_COMPAT}, nil
}

func DockerRuntimeSecrets(input *DockerRevision) ([]work.RuntimeSecret, error) {
	if len(input.GetSecrets()) > work.MaxRuntimeSecrets {
		return nil, ErrWorkDenied
	}
	var refs []work.RuntimeSecret
	for _, raw := range input.GetSecrets() {
		ref, err := runtimeSecretVersion(raw)
		if err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	if !work.ValidRuntimeSecrets(refs) {
		return nil, ErrWorkDenied
	}
	return refs, nil
}

type DockerSecretDelivery struct {
	resource work.ResourceRef
	Scope    BuildScope
	Ensure   work.StepNumber
	Ref      work.RuntimeSecret
	Secret   work.ID
	KeyID    work.Digest
	Sealed   []byte
}

func (DockerSecretDelivery) Kind() work.ActionKind        { return work.ActionDeliverSecret }
func (d DockerSecretDelivery) Resource() work.ResourceRef { return d.resource }

func BindDockerSecretDelivery(envelope *SignedEnvelope) (work.VerifiedEnvelope, error) {
	if envelope.GetRole() != WorkloadRole || envelope.GetAction() != agentv1.Action_ACTION_DELIVER_SECRET ||
		envelope.GetTargetKind() != ServerTarget || envelope.GetScope() != EnvironmentWorkScope ||
		CheckEnvelopeDigests(envelope) != nil {
		return work.VerifiedEnvelope{}, ErrWorkDenied
	}
	return bindBuildAction(envelope, func(resource work.ResourceRef, scope BuildScope) (work.TypedAction, error) {
		input := envelope.GetInput().GetDeliverSecret()
		ref, err := runtimeSecretVersion(input.GetSecret())
		secret, secretErr := work.ParseID(input.GetSecretId())
		key, keyOK := signerDigest(input.GetDeliveryKeyId())
		ensure, _, stage := work.ParseDockerSecretStep(work.StepNumber(envelope.GetStep()))
		if err != nil || !stage || secretErr != nil || secret == (work.ID{}) || !keyOK || key == (work.Digest{}) ||
			input.GetDestinationRef() != envelope.GetTargetId() ||
			len(input.GetSealedValue()) == 0 || len(input.GetSealedValue()) > 128<<10 {
			return nil, ErrWorkDenied
		}
		return DockerSecretDelivery{resource: resource, Scope: scope, Ensure: ensure, Ref: ref,
			Secret: secret, KeyID: key, Sealed: input.GetSealedValue()}, nil
	})
}

func EncodeDockerSecretDelivery(target work.ID, ref work.RuntimeSecret, in BuildDeliveryInput) ([]byte, error) {
	if target == (work.ID{}) || ref.Version != in.Version || !work.ValidRuntimeSecrets([]work.RuntimeSecret{ref}) ||
		in.Secret == (work.ID{}) || in.KeyID == (work.Digest{}) || len(in.Sealed) == 0 || len(in.Sealed) > 128<<10 {
		return nil, ErrWorkDenied
	}
	return Canonical(&agentv1.WorkInput{Action: &agentv1.WorkInput_DeliverSecret{DeliverSecret: &agentv1.DeliverSecret{
		DestinationRef: target.String(), SecretId: in.Secret.String(), DeliveryKeyId: in.KeyID[:],
		SealedValue: in.Sealed, Secret: runtimeSecretReference(ref),
	}}})
}

func IsDockerSecretDelivery(envelope *SignedEnvelope) bool {
	return envelope.GetInput().GetDeliverSecret().GetSecret().GetPurpose() == work.RuntimeSecretPurpose
}
