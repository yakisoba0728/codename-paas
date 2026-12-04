package deploy

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type Request struct {
	BaseGeneration work.Generation `json:"baseGeneration"`
	Git            *GitInput       `json:"git,omitempty"`
	OCI            *OCIInput       `json:"oci,omitempty"`
	RevisionRef    *work.ID        `json:"revisionRef,omitempty"`
	PlacementRefs  []work.ID       `json:"placementRefs,omitempty"`
}

type GitInput struct {
	SourceSHA    string   `json:"sourceSha"`
	BuildPoolRef *work.ID `json:"buildPoolRef,omitempty"`
}

type OCIInput struct {
	Digest      string   `json:"digest"`
	RegistryRef *work.ID `json:"registryRef,omitempty"`
}

type Snapshot struct {
	Generation work.Generation
	Base       Vector
	Desired    Vector
	Steps      []Step
}

// DeploymentRows resolves server-owned versions and effects and locks the state
// used to accept a deployment in the same tenant transaction.
type DeploymentRows interface {
	ResolveDeployment(context.Context, ports.TenantTx, ports.ScopedResource, Request) (Snapshot, error)
	InsertReview(context.Context, ports.TenantTx, model.PlanID, Review) error
	DeploymentReview(context.Context, ports.TenantTx, model.PlanID) (Review, error)
	// AcceptDeployment advances the target generation and stores the reviewed intent, without external effects.
	AcceptDeployment(context.Context, ports.TenantTx, model.ChangePlan, ports.ScopedResource, Review) error
}

type Store struct {
	Plans       plans.Store
	Deployments DeploymentRows
	Held        HeldRows
	Restarts    RestartRows
}

func (s Store) InTenant(tx ports.TenantTx) (plans.Rows, error) {
	if s.Plans == nil {
		return nil, errcode.PLATFORM001
	}
	base, err := s.Plans.InTenant(tx)
	if err != nil {
		return nil, err
	}
	return &rows{Rows: base, tx: tx, store: s}, nil
}

type rows struct {
	plans.Rows
	tx                 ports.TenantTx
	store              Store
	review             Review
	held               *HeldSnapshot
	expectedGeneration work.Generation
}

func (*rows) AllowApprovedIrreversible(action model.Action) bool {
	return action == Action || action == "planAppDelete"
}
func (*rows) RequireApplyMFA(action model.Action) bool { return RequiresApplyMFA(action) }

// RequiresApplyMFA reports whether a person applying a deployment plan of action must prove fresh MFA beyond what
// the action's policy rule asks: resolving a held operation does.
func RequiresApplyMFA(action model.Action) bool { return action == ResolveHeldAction }

func (r *rows) Boundary(ctx context.Context, subject ports.Principal, action model.Action, resource ports.ScopedResource, input json.RawMessage) (plans.Boundary, error) {
	base, err := r.Rows.Boundary(ctx, subject, action, resource, input)
	if err != nil {
		return plans.Boundary{}, err
	}
	if action != Action && action != ResolveHeldAction && action != RestartAction {
		return base, nil
	}
	if base.Resource.Scope != resource.Scope || base.Resource.Resource.ID != resource.Resource.ID ||
		resource.Resource.ID == (work.ID{}) || resource.Scope.EnvironmentID == (work.ID{}) {
		return plans.Boundary{}, errcode.RES001
	}
	rule, _ := policy.Lookup(action)
	base.Policy.Risk = rule.Risk
	base.Irreversible = false
	if _, err := policy.Evaluate(base.Access, subject, action, base.Resource, base.Policy, false); err != nil {
		return plans.Boundary{}, err
	}
	switch string(action) {
	case string(Action):
		return r.deploymentBoundary(ctx, base, input)
	case string(RestartAction):
		return r.restartBoundary(ctx, base, input)
	default:
		return r.heldBoundary(ctx, base, input)
	}
}

func (r *rows) deploymentBoundary(ctx context.Context, base plans.Boundary, input json.RawMessage) (plans.Boundary, error) {
	var request Request
	if err := decode(input, &request); err != nil || !request.valid() {
		return plans.Boundary{}, errcode.REQ006
	}
	if r.store.Deployments == nil {
		return plans.Boundary{}, errcode.PLATFORM001
	}
	snapshot, err := r.store.Deployments.ResolveDeployment(ctx, r.tx, base.Resource, request)
	if err != nil {
		return plans.Boundary{}, err
	}
	if snapshot.Generation != base.Resource.Resource.Generation {
		return plans.Boundary{}, errcode.PLAN003
	}
	review, err := Analyze(snapshot.Base, snapshot.Desired, snapshot.Steps)
	if err != nil {
		return plans.Boundary{}, err
	}
	if request.Git != nil && review.Desired.Source == 0 {
		return plans.Boundary{}, errcode.REQ006
	}
	if review.Desired.Image == (work.Digest{}) &&
		(request.Git == nil || !slices.ContainsFunc(snapshot.Steps, func(step Step) bool { return step.Stage == Build })) {
		return plans.Boundary{}, errcode.REQ006
	}
	if request.OCI != nil && request.OCI.Digest != "sha256:"+review.Desired.Image.String() {
		return plans.Boundary{}, errcode.PLAN003
	}
	base.DiffDigest, err = review.Digest()
	base.Policy.Risk, base.Irreversible = review.Risk, review.Irreversible
	base.Changes = []plans.ChangeUnit{{Target: base.Resource.Resource.ID, Transition: Action}}
	r.review, r.expectedGeneration = review, request.BaseGeneration
	return base, err
}

func (r *rows) InsertMetadata(ctx context.Context, id model.PlanID, metadata plans.Metadata) error {
	if (len(r.review.Steps) != 0 || r.held != nil) && metadata.Resource.Resource.Generation != r.expectedGeneration {
		return errcode.PLAN003
	}
	if r.held != nil && !r.held.resolvable() {
		return errcode.PLAN003
	}
	if len(r.review.Steps) != 0 {
		if err := r.store.Deployments.InsertReview(ctx, r.tx, id, r.review); err != nil {
			return err
		}
	}
	return r.Rows.InsertMetadata(ctx, id, metadata)
}

func (s Store) Registry(base ports.PlanRegistry) ports.PlanRegistry {
	return registry{Store: s, base: base}
}

type registry struct {
	Store
	base ports.PlanRegistry
}

func (r registry) CompletesInTransaction(tx ports.TenantTx, action model.Action) bool {
	base, ok := r.base.(plans.TransactionRegistry)
	return ok && base.CompletesInTransaction(tx, action)
}

func (r registry) ConfirmTransitionApply(ctx context.Context, confirmation ports.TransitionAdoptionConfirmation) error {
	base, ok := r.base.(plans.TransitionApplyPreparation)
	if !ok {
		return errcode.RUN002
	}
	return base.ConfirmTransitionApply(ctx, confirmation)
}

func (r registry) PrepareRouteApply(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan,
	meta plans.Metadata) (func(context.Context) context.Context, error) {
	base, ok := r.base.(plans.RouteApplyPreparation)
	if !ok {
		return nil, nil
	}
	return base.PrepareRouteApply(ctx, tx, plan, meta)
}

func (r registry) Lookup(action model.Action) (ports.PlanHandler, bool) {
	switch {
	case action == Action && r.Deployments != nil:
		return r.applyDeployment, true
	case action == RestartAction && r.Restarts != nil:
		return r.applyRestart, true
	case action == ResolveHeldAction && r.Held != nil:
		return r.applyResolution, true
	case r.base != nil:
		return r.base.Lookup(action)
	default:
		return nil, false
	}
}

func (s Store) applyDeployment(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan) error {
	rows, err := s.Plans.InTenant(tx)
	if err != nil {
		return err
	}
	metadata, err := rows.Metadata(ctx, plan.ID)
	if err != nil {
		return err
	}
	review, err := s.Deployments.DeploymentReview(ctx, tx, plan.ID)
	if err != nil {
		return err
	}
	fingerprint, err := review.Digest()
	if err != nil {
		return err
	}
	if fingerprint != metadata.DiffDigest {
		return errcode.PLATFORM001
	}
	return s.Deployments.AcceptDeployment(ctx, tx, plan, metadata.Resource, review)
}

func decode(raw json.RawMessage, dto any) error {
	if err := jsonv2.Unmarshal(raw, dto, jsonv2.RejectUnknownMembers(true)); err != nil {
		return errcode.REQ006
	}
	return nil
}

func (r Request) valid() bool {
	if r.BaseGeneration == 0 || len(r.PlacementRefs) > 100 || !validPlacements(r.PlacementRefs) {
		return false
	}
	switch {
	case r.Git != nil:
		sha := r.Git.SourceSHA
		return r.OCI == nil && r.RevisionRef == nil && (hexDigest(sha, 40) || hexDigest(sha, 64)) && validOptionalID(r.Git.BuildPoolRef)
	case r.OCI != nil:
		value, ok := strings.CutPrefix(r.OCI.Digest, "sha256:")
		return r.RevisionRef == nil && ok && hexDigest(value, 64) && validOptionalID(r.OCI.RegistryRef)
	default:
		return r.RevisionRef != nil && validOptionalID(r.RevisionRef)
	}
}

func validPlacements(placements []work.ID) bool {
	seen := make(map[work.ID]struct{}, len(placements))
	for _, id := range placements {
		if _, found := seen[id]; found || id == (work.ID{}) {
			return false
		}
		seen[id] = struct{}{}
	}
	return true
}

func validOptionalID(id *work.ID) bool { return id == nil || *id != (work.ID{}) }

func hexDigest(value string, length int) bool {
	return len(value) == length && strings.IndexFunc(value, func(c rune) bool {
		return (c < '0' || c > '9') && (c < 'a' || c > 'f')
	}) == -1 && strings.Trim(value, "0") != ""
}
