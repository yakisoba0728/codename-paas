package workcodec

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
)

const RegistryPullPurpose = "registry-pull"

type ImagePullDelivery struct {
	resource        work.ResourceRef
	Scope           BuildScope
	EnsureStep      work.StepNumber
	Image           work.Digest
	Secret, Version work.ID
	KeyID           work.Digest
	Sealed          []byte
}

func (ImagePullDelivery) Kind() work.ActionKind        { return work.ActionDeliverSecret }
func (d ImagePullDelivery) Resource() work.ResourceRef { return d.resource }

func PullImageDigest(repository string, digest work.Digest, version work.ID) (work.Digest, error) {
	if !validate.OCIRepository(repository) || digest == (work.Digest{}) || version == (work.ID{}) {
		return work.Digest{}, ErrWorkDenied
	}
	raw, err := Canonical(&agentv1.ImageReference{Repository: repository, Digest: digest[:], CredentialVersionId: version.String()})
	if err != nil {
		return work.Digest{}, err
	}
	return sha256.Sum256(raw), nil
}

func PullDestination(step work.StepNumber, image work.Digest) (string, error) {
	if step == 0 || image == (work.Digest{}) {
		return "", ErrWorkDenied
	}
	return "pull:" + strconv.FormatUint(uint64(step), 10) + ":sha256:" + image.String(), nil
}

func ParsePullDestination(ref string) (work.StepNumber, work.Digest, error) {
	prefix, digest, ok := strings.Cut(ref, ":sha256:")
	decimal, hasPrefix := strings.CutPrefix(prefix, "pull:")
	step, stepErr := strconv.ParseUint(decimal, 10, 32)
	image, digestErr := hex.DecodeString(digest)
	if !ok || !hasPrefix || stepErr != nil || digestErr != nil || len(image) != sha256.Size {
		return 0, work.Digest{}, ErrWorkDenied
	}
	expected, err := PullDestination(work.StepNumber(step), work.Digest(image))
	if err != nil || expected != ref {
		return 0, work.Digest{}, ErrWorkDenied
	}
	return work.StepNumber(step), work.Digest(image), nil
}

func BindImagePullDelivery(envelope *SignedEnvelope) (work.VerifiedEnvelope, error) {
	if envelope.GetRole() != WorkloadRole || envelope.GetAction() != agentv1.Action_ACTION_DELIVER_SECRET ||
		envelope.GetTargetKind() != ServerTarget || envelope.GetScope() != EnvironmentWorkScope ||
		CheckEnvelopeDigests(envelope) != nil {
		return work.VerifiedEnvelope{}, ErrWorkDenied
	}
	return bindBuildAction(envelope, func(resource work.ResourceRef, scope BuildScope) (work.TypedAction, error) {
		return decodeImagePullDelivery(envelope, resource, scope)
	})
}

// decodeImagePullDelivery checks a registry pull credential delivery: the
// destination names another step's image, the IDs and delivery key are set and
// the sealed value is delivered as a file.
func decodeImagePullDelivery(envelope *SignedEnvelope, resource work.ResourceRef, scope BuildScope) (work.TypedAction, error) {
	input := envelope.GetInput().GetDeliverSecret()
	material := input.GetSecret()
	step, image, err := ParsePullDestination(input.GetDestinationRef())
	secret, secretErr := work.ParseID(input.GetSecretId())
	version, versionErr := work.ParseID(material.GetVersionId())
	key, keyOK := signerDigest(input.GetDeliveryKeyId())
	if err != nil || step == work.StepNumber(envelope.Step) || secretErr != nil || versionErr != nil ||
		secret == (work.ID{}) || version == (work.ID{}) || !keyOK || key == (work.Digest{}) ||
		material.GetKey() != RegistryPullPurpose || material.GetPurpose() != RegistryPullPurpose ||
		material.GetDelivery() != agentv1.SecretDeliveryMode_SECRET_DELIVERY_MODE_FILE ||
		len(input.GetSealedValue()) == 0 || len(input.GetSealedValue()) > 128<<10 {
		return nil, ErrWorkDenied
	}
	return ImagePullDelivery{resource: resource, Scope: scope, EnsureStep: step, Image: image, Secret: secret,
		Version: version, KeyID: key, Sealed: input.GetSealedValue()}, nil
}

func EncodeImagePullDelivery(step work.StepNumber, image work.Digest, in BuildDeliveryInput) ([]byte, error) {
	destination, err := PullDestination(step, image)
	if err != nil {
		return nil, err
	}
	return encodeSealedDelivery(destination, RegistryPullPurpose, RegistryPullPurpose, in.Secret, in.Version, in.KeyID, in.Sealed)
}
