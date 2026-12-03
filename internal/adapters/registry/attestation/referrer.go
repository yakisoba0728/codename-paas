package attestation

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	OCIArtifactType = "application/vnd.codename.oci-approval.v1+json"
	OCIAnnotation   = "example.codename.oci-approval.v1"
)

// ReadApproval verifies a registry referrer against the approved digest and trust key.
func ReadApproval(ctx context.Context, client *registry.Client, job ports.SupplyJob, credential secretvalue.Value,
	keys OCIKeys) (ports.OCIApproval, error) {
	if keys == nil {
		return ports.OCIApproval{}, errcode.WORK001
	}
	if _, ok := keys(job.Ref.Organization, job.Source.Registry, job.Source.RegistryGeneration); !ok {
		return ports.OCIApproval{}, errcode.WORK001
	}
	return VerifyPinned(ctx, client, job, credential, func(ctx context.Context, image registry.PinnedImage) (ports.OCIApproval, error) {
		proof, err := loadApproval(ctx, client, image, credential)
		if err != nil {
			return ports.OCIApproval{}, err
		}
		if err := keys.VerifyOCI(job, proof); err != nil {
			return ports.OCIApproval{}, err
		}
		platforms, err := client.Platforms(ctx, image.Digest, credential)
		if err != nil {
			return ports.OCIApproval{}, err
		}
		claimed := slices.Clone(proof.Platforms)
		slices.Sort(claimed)
		if !slices.Equal(claimed, platforms) {
			return ports.OCIApproval{}, errcode.WORK001
		}
		return proof, nil
	})
}

func loadApproval(ctx context.Context, client *registry.Client, image registry.PinnedImage, credential secretvalue.Value) (ports.OCIApproval, error) {
	raw, err := client.ReadReferrerManifest(ctx, image.Digest, OCIArtifactType, credential)
	if err != nil {
		return ports.OCIApproval{}, err
	}
	var manifest struct {
		ArtifactType string
		MediaType    string
		Subject      struct{ Digest string }
		Annotations  map[string]string
	}
	if json.Unmarshal(raw, &manifest) != nil || manifest.ArtifactType != OCIArtifactType ||
		manifest.MediaType != "application/vnd.oci.image.manifest.v1+json" || manifest.Subject.Digest != "sha256:"+image.Digest.String() {
		return ports.OCIApproval{}, errcode.WORK001
	}
	var proof ports.OCIApproval
	annotation := manifest.Annotations[OCIAnnotation]
	if len(annotation) > 4096 || json.Unmarshal([]byte(annotation), &proof) != nil {
		return ports.OCIApproval{}, errcode.WORK001
	}
	return proof, nil
}
