package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/registry/attestation"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type ociSupplyTestRegistry map[string]ports.BoundedResponse

func (responses ociSupplyTestRegistry) Do(_ context.Context, _ ports.ApprovedDestination, req ports.BoundedRequest) (ports.BoundedResponse, error) {
	if req.Method != "GET" || req.FollowRedirects || len(req.Header["Authorization"]) != 0 {
		return ports.BoundedResponse{}, ports.ErrDestination
	}
	if response, ok := responses[req.URL]; ok {
		return response, nil
	}
	return ports.BoundedResponse{Status: 404}, nil
}

type ociSupplyTestIntake struct {
	job       ports.SupplyJob
	verifier  ports.OCIProofVerifier
	finalized []byte
}

func (i *ociSupplyTestIntake) Load(_ context.Context, _ ports.SupplyWorkRef) (*ports.SupplyJob, error) {
	return &i.job, nil
}

func (i *ociSupplyTestIntake) Finalize(_ context.Context, result ports.SupplyResult) (work.ID, error) {
	if result.OCI == nil || result.Ref != i.job.Ref {
		return work.ID{}, errcode.WORK001
	}
	if err := i.verifier.VerifyOCI(i.job, *result.OCI); err != nil {
		return work.ID{}, err
	}
	i.finalized = result.OCI.Signature
	return work.ID{5}, nil
}

func TestProductOCIApprovalDispatch(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	requireNoErrorOCI(t, err)
	defer clear(private)
	for _, tc := range []struct {
		name    string
		want    errcode.Code
		legacy  bool
		change  func(*ports.SupplyJob, *ociTrustedKey)
		damaged string
	}{
		{name: "native"},
		{name: "legacy", legacy: true},
		{name: "forged", want: errcode.WORK001, damaged: "signature"},
		{name: "no signature", want: errcode.WORK001, damaged: "missing-signature"},
		{name: "no referrer", want: errcode.WORK001, damaged: "missing-referrer"},
		{name: "digest swapped", want: errcode.WORK001, damaged: "image"},
		{name: "referrer swapped", want: errcode.WORK001, damaged: "artifact"},
		{name: "wrong subject", want: errcode.WORK001, damaged: "subject"},
		{name: "false platform", want: errcode.WORK001, damaged: "platform"},
		{name: "missing trust file", want: errcode.WORK001, damaged: "missing-key-file"},
		{name: "missing key", want: errcode.WORK001, change: func(_ *ports.SupplyJob, key *ociTrustedKey) {
			key.Registry = work.ID{9}
		}},
		{name: "wrong generation", want: errcode.WORK001, change: func(job *ports.SupplyJob, key *ociTrustedKey) {
			job.Source.RegistryGeneration++
			key.Generation = job.Source.RegistryGeneration
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			job := ports.SupplyJob{
				Ref:    ports.SupplyWorkRef{Organization: work.ID{1}, Operation: ports.OperationID{2}, TrustGeneration: 1},
				Scope:  model.ScopeRef{OrganizationID: work.ID{1}},
				Source: ports.DeploymentSource{Registry: work.ID{3}, RegistryGeneration: 1, Repository: "https://registry.example.test/image"},
			}
			transport, expected := ociApprovalFixture(t, &job, private, tc.legacy, tc.damaged)
			key := ociTrustedKey{ociKeyBinding{Organization: job.Ref.Organization, Registry: job.Source.Registry,
				Generation: job.Source.RegistryGeneration}, public}
			if tc.change != nil {
				tc.change(&job, &key)
			}
			var keyFile string
			if tc.damaged != "missing-key-file" {
				keyFile = filepath.Join(t.TempDir(), "keys.json")
				requireNoErrorOCI(t, os.WriteFile(keyFile, ociTestJSON(t, []ociTrustedKey{key}), 0o600))
			}
			finalized, err := dispatchProductOCIApproval(t, job, keyFile, transport)
			if tc.want != "" {
				if errcode.Of(err) != tc.want || finalized != nil {
					t.Fatalf("invalid OCI approval reached intake: %v", err)
				}
				return
			}
			requireNoErrorOCI(t, err)
			if !bytes.Equal(finalized, expected) {
				t.Fatal("intake did not receive the original CI signature")
			}
		})
	}
}

func dispatchProductOCIApproval(t *testing.T, job ports.SupplyJob, keyFile string,
	transport ociSupplyTestRegistry) ([]byte, error) {
	t.Helper()
	t.Setenv("CODENAME_OCI_TRUST_KEYS_FILE", keyFile)
	endpoint := cpipc.Endpoint{Path: "/run/codename/supply.sock", PeerUID: 21003}
	role, services, err := (productConfig{SupplyIntake: &endpoint}).configuredProductWorker("fixture")
	requireNoErrorOCI(t, err)
	if role.GitHubIntake != endpoint || services.oci == nil {
		t.Fatal("OCI intake was not configured without GitHub")
	}
	api, err := configuredSupplyIntake("1", keyFile)
	requireNoErrorOCI(t, err)
	intake := &ociSupplyTestIntake{job: job, verifier: api.OCIVerifier}
	var deps WorkerDependencies
	services.oci.configure(&deps, nil, nil, transport)
	err = deps.Supply.Dispatch(intake, func(context.Context, ports.DispatchNotice) error {
		t.Error("OCI dispatch fell through to another effect")
		return nil
	})(t.Context(), ports.DispatchNotice{DispatchRef: ports.DispatchRef{OrganizationID: job.Ref.Organization},
		OperationID: job.Ref.Operation, Step: 1, TrustGeneration: job.Ref.TrustGeneration})
	return intake.finalized, err
}

func ociApprovalFixture(t *testing.T, job *ports.SupplyJob, key ed25519.PrivateKey, legacy bool, damaged string) (ociSupplyTestRegistry, []byte) {
	t.Helper()
	const (
		base      = "https://registry.example.test/v2/image"
		imageType = "application/vnd.oci.image.manifest.v1+json"
		indexType = "application/vnd.oci.image.index.v1+json"
	)
	config := []byte(`{"os":"linux","architecture":"amd64"}`)
	configDigest := "sha256:" + work.Digest(sha256.Sum256(config)).String()
	image := ociTestJSON(t, map[string]any{
		"schemaVersion": 2, "mediaType": imageType, "config": map[string]string{"digest": configDigest}, "layers": []any{},
	})
	job.Source.Image = sha256.Sum256(image)
	imageDigest := "sha256:" + job.Source.Image.String()
	platforms := []string{"linux/amd64"}
	if damaged == "platform" {
		platforms = []string{"linux/arm64"}
	}
	message, err := attestation.OCIApprovalMessage(*job, platforms)
	requireNoErrorOCI(t, err)
	signed := ed25519.Sign(key, message)
	proof := ports.OCIApproval{Platforms: platforms, Signature: bytes.Clone(signed)}
	switch damaged {
	case "signature":
		proof.Signature[0] ^= 1
	case "missing-signature":
		proof.Signature = nil
	}
	subject := imageDigest
	if damaged == "subject" {
		subject = configDigest
	}
	artifact := ociTestJSON(t, map[string]any{
		"schemaVersion": 2, "mediaType": imageType, "artifactType": attestation.OCIArtifactType,
		"config": map[string]string{"digest": configDigest}, "layers": []any{}, "subject": map[string]string{"digest": subject},
		"annotations": map[string]string{attestation.OCIAnnotation: string(ociTestJSON(t, proof))},
	})
	artifactDigest := "sha256:" + work.Digest(sha256.Sum256(artifact)).String()
	index := ociTestJSON(t, map[string]any{
		"schemaVersion": 2, "mediaType": indexType, "manifests": []any{
			map[string]any{"mediaType": imageType, "artifactType": attestation.OCIArtifactType, "size": len(artifact), "digest": artifactDigest},
		},
	})
	response := func(mediaType string, body []byte) ports.BoundedResponse {
		return ports.BoundedResponse{Status: 200, Header: map[string][]string{"Content-Type": {mediaType}}, Body: body}
	}
	if damaged == "image" {
		image = append(image, ' ')
	}
	if damaged == "artifact" {
		artifact = append(artifact, ' ')
	}
	registry := ociSupplyTestRegistry{
		base + "/manifests/" + imageDigest:    response(imageType, image),
		base + "/manifests/" + artifactDigest: response(imageType, artifact),
		base + "/blobs/" + configDigest:       response("application/octet-stream", config),
	}
	switch {
	case legacy:
		registry[base+"/manifests/sha256-"+job.Source.Image.String()] = response(indexType, index)
	case damaged != "missing-referrer":
		registry[base+"/referrers/"+imageDigest] = response(indexType, index)
	}
	return registry, signed
}

func ociTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	requireNoErrorOCI(t, err)
	return raw
}

func requireNoErrorOCI(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
