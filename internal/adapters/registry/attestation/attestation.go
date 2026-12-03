package attestation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"slices"

	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// OCIKeys resolves the trusted public key for the approved registry binding.
type OCIKeys func(org, registry work.ID, generation work.Generation) (ed25519.PublicKey, bool)

var _ ports.OCIProofVerifier = OCIKeys(nil)

func (keys OCIKeys) VerifyOCI(job ports.SupplyJob, approval ports.OCIApproval) error {
	if keys == nil {
		return errcode.WORK001
	}
	key, ok := keys(job.Ref.Organization, job.Source.Registry, job.Source.RegistryGeneration)
	if !ok || len(key) != ed25519.PublicKeySize || len(approval.Signature) != ed25519.SignatureSize {
		return errcode.WORK001
	}
	message, err := OCIApprovalMessage(job, approval.Platforms)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, message, approval.Signature) {
		return errcode.WORK001
	}
	return nil
}

func OCIApprovalMessage(job ports.SupplyJob, platforms []string) ([]byte, error) {
	src := job.Source
	if src.Git != nil || src.Image == (work.Digest{}) || src.Registry == (work.ID{}) ||
		src.RegistryGeneration == 0 || job.Ref.Organization == (work.ID{}) || src.Repository == "" ||
		len(platforms) == 0 || len(platforms) > 2 {
		return nil, errcode.REQ006
	}
	canonical := slices.Clone(platforms)
	slices.Sort(canonical)
	preimage, err := json.Marshal(struct {
		Organization, Registry work.ID
		Generation             work.Generation
		Repository             string
		Digest                 work.Digest
		Platforms              []string
	}{job.Ref.Organization, src.Registry, src.RegistryGeneration, src.Repository, src.Image, canonical})
	if err != nil {
		return nil, err
	}
	return append([]byte("codename/registry-image/v1\x00"), preimage...), nil
}

// VerifyPinned resolves the exact bytes before requesting their signed provenance.
func VerifyPinned(ctx context.Context, client *registry.Client, job ports.SupplyJob, credential secretvalue.Value,
	proof func(context.Context, registry.PinnedImage) (ports.OCIApproval, error)) (ports.OCIApproval, error) {
	if client == nil || proof == nil || job.Source.Git != nil ||
		job.Source.Repository != client.Repository() || job.Source.Image == (work.Digest{}) {
		return ports.OCIApproval{}, registry.ErrReference
	}
	image, err := client.Resolve(ctx, "sha256:"+job.Source.Image.String(), credential)
	if err != nil {
		return ports.OCIApproval{}, err
	}
	return proof(ctx, image)
}
