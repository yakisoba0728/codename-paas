package ports

import (
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

type DeploymentSource struct {
	Registry           ID
	RegistryGeneration work.Generation
	Repository         string
	PullCredential     ID
	PushCredential     ID
	Image              Digest
	Git                *DeploymentGitSource
	Secrets            []SupplySecret
}

type SupplySecret struct {
	Service    ID
	Binding    SecretVersionRef
	Name       string
	Generation work.Generation
}

type DeploymentGitSource struct {
	ClaimedURL     string
	Revision       SourceRevision
	Generation     work.Generation
	Installation   int64
	Repository     int64
	AppKey         ID
	Pool           ID
	PoolGeneration work.Generation
	Platform       string
	MaxConcurrent  int
	Builders       []BuildMember
	Build          DockerfileInput
}

type DockerfileInput struct {
	Context    string
	Dockerfile string
	Strategy   string
	Target     string
	Args       map[string]string
	Secrets    []ID
}

type BuildMember struct {
	Server     ID
	Generation work.Generation
}

type SupplyWorkRef struct {
	Organization    ID
	Operation       OperationID
	TrustGeneration work.Generation
}

type SupplyJob struct {
	Ref                   SupplyWorkRef
	Scope                 model.ScopeRef
	Application           ID
	ApplicationGeneration work.Generation
	Artifact              ID
	Source                DeploymentSource
	// Present when the signer already verified the build. Delivery replay
	// goes directly to revision intake in that case.
	VerifiedBuild ID
	Ready         bool
}

type OCIApproval struct {
	Platforms []string
	Signature []byte
}

type SupplyResult struct {
	Ref           SupplyWorkRef
	VerifiedBuild ID
	OCI           *OCIApproval
}

type OCIProofVerifier interface {
	VerifyOCI(SupplyJob, OCIApproval) error
}
