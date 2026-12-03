package attestation

import (
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestOCIApprovalSignatureBindsDigestAndRegistry(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	job := ports.SupplyJob{Ref: ports.SupplyWorkRef{Organization: work.ID{1}},
		Source: ports.DeploymentSource{Registry: work.ID{2}, RegistryGeneration: 3,
			Repository: "https://registry.test/project/app", Image: work.Digest{4}}}
	proof := ports.OCIApproval{Platforms: []string{"linux/amd64", "linux/arm64"}}
	message, err := OCIApprovalMessage(job, proof.Platforms)
	if err != nil {
		t.Fatal(err)
	}
	proof.Signature = ed25519.Sign(private, message)
	verify := OCIKeys(func(org, registry work.ID, generation work.Generation) (ed25519.PublicKey, bool) {
		return pub, org == job.Ref.Organization && registry == job.Source.Registry && generation == job.Source.RegistryGeneration
	})
	if err := verify.VerifyOCI(job, proof); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*ports.SupplyJob){
		func(changed *ports.SupplyJob) { changed.Source.Image[0]++ },
		func(changed *ports.SupplyJob) { changed.Source.Repository += "other" },
		func(changed *ports.SupplyJob) { changed.Source.RegistryGeneration++ },
		func(changed *ports.SupplyJob) { changed.Ref.Organization[0]++ },
	} {
		changed := job
		mutate(&changed)
		if err := verify.VerifyOCI(changed, proof); !errors.Is(err, errcode.WORK001) {
			t.Fatalf("changed signed binding accepted: %v", changed.Source)
		}
	}
}
