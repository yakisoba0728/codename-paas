package ports

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

type SupplyQuery struct {
	Scope                  TenantScope
	Action                 model.Action
	ID, After, Application work.ID
	Limit                  int32
}

type SupplyMetadata struct {
	ID                   work.ID
	Name                 string
	Generation           work.Generation
	CreatedAt, UpdatedAt time.Time
}

type BuildPoolRecord struct {
	SupplyMetadata
	Architecture  string
	MaxConcurrent int
	Servers       []work.ID
}

type ArtifactRecord struct {
	SupplyMetadata
	Digest    work.Digest
	SourceSHA *string
	Platforms []string
}

type RegistryRecord struct {
	SupplyMetadata
	Origin, Repository string
}

type SourceRecord struct {
	SupplyMetadata
	Branch, RepositoryID string
}

type SecretRecord struct {
	SupplyMetadata
	Project, Environment work.ID
	Version              int
	NeedsReview          bool
	Applications         []work.ID
}

type SupplyReader interface {
	BuildPools(context.Context, SupplyQuery) ([]BuildPoolRecord, error)
	Artifacts(context.Context, SupplyQuery) ([]ArtifactRecord, error)
	Registries(context.Context, SupplyQuery) ([]RegistryRecord, error)
	Sources(context.Context, SupplyQuery) ([]SourceRecord, error)
	Secrets(context.Context, SupplyQuery) ([]SecretRecord, error)
	SecretScope(context.Context, TenantScope, work.ID) (TenantScope, error)
	ApplicationScope(context.Context, TenantScope, work.ID) (TenantScope, error)
	SecretKeyID(context.Context, TenantScope, string) (work.ID, error)
	NamedSupplyID(context.Context, TenantScope, model.Action, string) (work.ID, error)
	EnvironmentProject(context.Context, work.ID, work.ID, Principal) (work.ID, error)
}

const (
	PlanBuildPoolSet   model.Action = "planBuildPoolSet"
	PlanRegistrySet    model.Action = "planRegistrySet"
	PlanSourceConnect  model.Action = "planSourceConnect"
	PlanArtifactSubmit model.Action = "planArtifactSubmit"
	PlanSecretSet      model.Action = "planSecretSet"
	PlanSecretBind     model.Action = "planSecretBind"
	PlanSecretRevoke   model.Action = "planSecretRevoke"
)

func IsSupplyPlan(action model.Action) bool {
	switch string(action) {
	case string(PlanBuildPoolSet), string(PlanRegistrySet), string(PlanSourceConnect), string(PlanArtifactSubmit), string(PlanSecretSet), string(PlanSecretBind), string(PlanSecretRevoke):
		return true
	default:
		return false
	}
}

type SupplyPoolSpec struct {
	Architecture  string
	MaxConcurrent int32
	ServerRefs    []work.ID
}

type SupplyPoolPlan struct {
	Name           string
	Spec           SupplyPoolSpec
	BaseGeneration int64
}

type SupplyRegistryPlan struct {
	Name, Origin, Repository             string
	PullCredentialRef, PushCredentialRef *work.ID
	BaseGeneration                       int64
}

type SupplySourcePlan struct {
	Name, AppID, InstallationID, RepositoryID, ApprovedBranch string
	PrivateKeyRef, WebhookSecretRef                           work.ID
	BaseGeneration                                            int64
}

type SupplyArtifactPlan struct {
	Digest             work.Digest
	RegistryRef        work.ID
	SourceSHA          *string
	Platforms          []string
	RegistryGeneration work.Generation
	BaseGeneration     int64
}

type SupplySecretValuePlan struct {
	Key            string
	Purpose        SecretPurpose
	BaseGeneration int64
	Promotion      SecretPromotionBinding `json:"secretPromotion,omitempty"`
}

type SecretPromotionBinding struct {
	Stage   StagedValueRef
	Version SecretVersionRef
}

type SupplySecretBindPlan struct {
	SecretRef              work.ID
	Service, Key, Delivery string
	Version                int64
	BaseGeneration         int64
}

type SupplySecretRevokePlan struct {
	BaseGeneration int64
}

// RegistryInspection identifies the approved repository and pull credential by
// generation. The worker independently resolves both before sending a request.
type RegistryInspection struct {
	Scope                                                      model.ScopeRef
	Application, Registry, PullVersion                         work.ID
	ApplicationGeneration, RegistryGeneration, TrustGeneration work.Generation
	Digest                                                     work.Digest
}

func (r RegistryInspection) Valid() bool {
	return r.Scope.InstallationID != (work.ID{}) && r.Scope.OrganizationID != (work.ID{}) &&
		r.Scope.ProjectID != (work.ID{}) && r.Scope.EnvironmentID != (work.ID{}) &&
		r.Application != (work.ID{}) && r.Registry != (work.ID{}) && r.PullVersion != (work.ID{}) &&
		r.ApplicationGeneration > 0 && r.RegistryGeneration > 0 && r.TrustGeneration > 0 && r.Digest != (work.Digest{})
}
