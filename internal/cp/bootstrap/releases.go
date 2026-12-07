package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/rest"
	"github.com/codename-dev/codename/internal/cp/rest/release"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/domain/observability"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/policy"
	domainrelease "github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/domain/routing"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/lifecycle"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

type SupplyIntakeConfig struct {
	OCIVerifier ports.OCIProofVerifier
}

type ReleaseDependencies struct {
	TransitionReview  ports.TransitionAdoptionReviewer
	TransitionConfirm ports.TransitionAdoptionConfirmer
	// TransitionAwait waits outside the plan transaction until the signer
	// has a stored observation at its review floor.
	TransitionAwait        func(context.Context, ports.TransitionAdoptionRequest) error
	RouteTransition        ports.RouteTransitionChecker
	KubernetesRoute        ports.KubernetesRouteCapabilityChecker
	TailnetRedeemer        ports.TailnetJoinRedeemer
	RouteTXT               ports.VerifyRouteTXT
	Store                  *postgres.Store
	Identity               *postgres.IdentityStore
	Installation           work.ID
	CursorKey              work.Digest
	PlanKey                secretvalue.Value
	StepUp                 ports.StepUpAuthenticator
	Confirmation           plans.Confirmation
	Held                   deploy.HeldRows
	GitHubIntake           cpipc.Endpoint
	SupplyIntake           *SupplyIntakeConfig
	GitHubPrincipal        ports.SubjectID
	WebhookStore           *postgres.Store
	WebhookVerify          postgres.GitHubIngressVerifier
	SecretStage            func(context.Context, ports.TenantTx, ports.PlanRef, ports.WriteOnlyValue) error
	InspectRegistry        func(context.Context, postgres.ArtifactRegistry, work.Digest) ([]string, error)
	InspectPrivateRegistry cpipc.RegistryInspector
	ObserveRouteTXT        routing.TXTObserver
	TailnetReady           func(context.Context) bool
}

func StartReleaseAPI(ctx context.Context, config APIConfig, deps APIDependencies, releases ReleaseDependencies) (*API, error) {
	if releases.Store == nil || releases.Identity == nil || deps.Identity == nil {
		return nil, errcode.REQ006
	}
	if releases.SupplyIntake != nil && releases.GitHubIntake == (cpipc.Endpoint{}) {
		return nil, cpipc.ErrConfig
	}
	deployments := postgres.DeploymentStore{SourceIntake: releases.SupplyIntake != nil}
	if releases.RouteTXT == nil {
		resolver, err := egress.DNSResolver(netip.MustParseAddr("1.1.1.1"))
		if err != nil {
			return nil, err
		}
		observe := routing.ObserveTXT(routing.TXTLookup(egress.AuthoritativeTXT{Recursive: resolver}), routing.TXTLookup(resolver))
		releases.RouteTXT = func(ctx context.Context, claim ports.HostClaim, token ports.PendingTXT, now time.Time) error {
			return routing.VerifyPendingHost(ctx, claim, token, observe, now)
		}
	}
	hierarchy := postgres.HierarchyActions{}
	fleet := postgres.FleetPlans{}
	registry := &releasePlanRegistry{deployment: deployments, fleet: fleet, HierarchyActions: hierarchy, await: releases.TransitionAwait,
		transition: postgres.TransitionAdoptions{Review: releases.TransitionReview, Confirm: releases.TransitionConfirm},
		edge: postgres.EdgeConfiguration{RouteTXT: releases.RouteTXT, RouteWork: agentwire.EncodeRouteWork, RouteTransition: releases.RouteTransition,
			KubernetesRouteWork: agentwire.EncodeKubernetesRouteWork, KubernetesRoute: releases.KubernetesRoute}}
	backing := postgres.NewPlanStore(releases.Identity, supplyEvaluator(registry.evaluate))
	registry.backup.Plans = backing
	registry.edge.Plans = backing
	held := releases.Held
	if held == nil {
		held = postgres.DeploymentHolds{}
	}
	stores := deploy.Store{Deployments: deployments, Restarts: deployments, Held: held, Plans: plans.Store(backing)}
	log := audit.New(audit.Writer(releases.Identity), func(action model.Action) bool {
		_, known := policy.Lookup(action)
		return known
	})
	now := clock.Real{}
	planner, err := plans.New(plans.Repository(releases.Identity), stores, stores.Registry(registry), log, now, id.Random{},
		releases.StepUp, releases.Confirmation, releases.PlanKey)
	if err != nil {
		return nil, err
	}
	deps.Fleet = &rest.Fleet{Reader: releases.Store, Subjects: releases.Store, Placement: releases.Store, Enrollment: releases.Identity, Quarantine: releases.Identity, Authorizer: policy.New(policy.Source(backing)), Generation: releases.Store.FleetPolicyGeneration,
		Installation: releases.Installation, CursorKey: releases.CursorKey, Now: now.Now}
	if deps.ResolveCluster == nil {
		deps.ResolveCluster = resolveClusterVerification(releases.Store, releases.Installation)
	}
	ops := &release.PlanOperations{Service: planner, Reader: release.PlanReader(releases.Store), Installation: releases.Installation}
	deps.PlanOperations = ops
	deps.Hierarchy = releases.Identity
	deps.OrganizationAI = releases.Identity
	deps.StreamSource = observability.HistorySource{StreamHistory: releases.Identity}
	deps.History = releases.Identity
	deps.HierarchyInstallation = releases.Installation
	deps.HierarchyCursorKey = releases.CursorKey
	deps.BackupResources = &rest.BackupResources{
		Reader: postgres.BackupStore{Plans: backing}, Installation: releases.Installation, CursorKey: releases.CursorKey,
	}
	deps.Supply = supplyDependencies(backing, releases)
	deps.Edge = &rest.EdgeServices{Inventory: backing, Specs: backing, ConfigurationTarget: backing.ConfigurationTarget, PrepareRouteInput: registry.edge.PrepareRouteInput, Installation: releases.Installation, CursorKey: releases.CursorKey, Clock: now}
	if releases.TailnetRedeemer != nil {
		deps.Edge.TailnetClaim = tailnetClaim(releases)
		deps.Edge.TailnetReady = releases.TailnetReady
	}
	if deps.VerifyRoute == nil {
		deps.VerifyRoute = routeVerifier(releases, backing, now).Verify
	}
	if err := releases.configureWebhook(config, &deps); err != nil {
		return nil, err
	}
	deps.Releases, err = release.New(ports.ReleaseReader(releases.Store), policy.New(policy.Source(backing)), releases.Store.ReleasePolicyGeneration,
		ops, releases.Installation, releases.CursorKey, now.Now)
	if err != nil {
		return nil, err
	}
	deps.PlanAppRestart = deps.Releases.PlanAppRestart
	if config.WebhookAddress == "" && releases.GitHubIntake == (cpipc.Endpoint{}) {
		return StartAPI(ctx, config, deps)
	}
	return startReleaseWithGitHubIntake(ctx, config, deps, releases)
}

func startReleaseWithGitHubIntake(ctx context.Context, config APIConfig, deps APIDependencies, releases ReleaseDependencies) (*API, error) {
	actor, err := model.NewSubject(releases.GitHubPrincipal, model.SubjectSystem)
	if err != nil {
		return nil, err
	}
	run, cancel := context.WithCancel(ctx)
	ids := id.Random{}
	ipc, err := releaseSourceIntake(run, releases, actor, ids)
	if err != nil {
		cancel()
		return nil, err
	}
	api, err := StartAPI(run, config, deps)
	if err != nil {
		cancel()
		return nil, errors.Join(err, ipc.Wait())
	}
	all := &API{ManagementAddress: api.ManagementAddress, WebhookAddress: api.WebhookAddress}
	all.Task = lifecycle.Start(func() error { return waitProductPair(cancel, api.Wait, ipc.Wait) })
	return all, nil
}

type releasePlanRegistry struct {
	transition postgres.TransitionAdoptions
	await      func(context.Context, ports.TransitionAdoptionRequest) error
	deployment postgres.DeploymentStore
	fleet      postgres.FleetPlans
	backup     postgres.BackupConfiguration
	backupJobs postgres.BackupJobPlans
	edge       postgres.EdgeConfiguration
	postgres.HierarchyActions
}

func (r *releasePlanRegistry) evaluate(ctx context.Context, tx ports.TenantTx, action model.Action,
	resource ports.ScopedResource, input json.RawMessage) (postgres.PlanEvaluation, error) {
	switch {
	case action == model.PlanTransitionAdoption:
		return r.transition.Evaluate(ctx, tx, resource, input)
	case plans.EdgeConfiguration(action):
		return r.edge.Evaluate(ctx, tx, action, resource, input)
	case postgres.IsBackupJob(action):
		return r.backupJobs.Evaluate(ctx, tx, action, resource, input)
	case postgres.IsBackupConfiguration(action):
		return r.backup.Evaluate(ctx, tx, action, resource, input)
	case model.FleetPlan(action):
		return r.fleet.Evaluate(ctx, tx, action, resource, input)
	}
	if _, ok := r.HierarchyActions.Lookup(action); ok {
		return r.Evaluate(ctx, tx, action, resource, input)
	}
	return r.deployment.Evaluate(ctx, tx, action, resource, input)
}

func (r *releasePlanRegistry) PrepareRouteApply(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan,
	meta plans.Metadata) (func(context.Context) context.Context, error) {
	return r.edge.PrepareRouteApply(ctx, tx, plan, meta)
}

// AwaitTransitionReview runs before the plan transaction of an adoption plan.
func (r *releasePlanRegistry) AwaitTransitionReview(ctx context.Context, scope model.ScopeRef, operation work.ID, input json.RawMessage) error {
	if r.await == nil {
		return nil
	}
	var refs struct {
		Resource work.ID `json:"resourceRef"`
		Target   work.ID `json:"targetRef"`
	}
	if json.Unmarshal(input, &refs) != nil || refs.Resource == (work.ID{}) || refs.Target == (work.ID{}) {
		return nil
	}
	return r.await(ctx, ports.TransitionAdoptionRequest{Scope: scope, Operation: operation, Resource: refs.Resource, Target: refs.Target})
}

func (r *releasePlanRegistry) ConfirmTransitionApply(ctx context.Context, confirmation ports.TransitionAdoptionConfirmation) error {
	if r.transition.Confirm == nil {
		return errcode.RUN002
	}
	return r.transition.Confirm(ctx, confirmation)
}

func (r *releasePlanRegistry) CompletesInTransaction(tx ports.TenantTx, action model.Action) bool {
	return plans.LocalConfiguration(action) || model.FleetPlan(action) || ports.IsSupplyPlan(action) || r.HierarchyActions.CompletesInTransaction(tx, action)
}

func (r *releasePlanRegistry) Lookup(action model.Action) (ports.PlanHandler, bool) {
	if action == model.PlanTransitionAdoption {
		return r.transition.Apply, true
	}
	if postgres.IsBackupJob(action) {
		return r.backupJobs.Apply, true
	}
	if postgres.IsBackupConfiguration(action) {
		return r.backup.Apply, true
	}
	if ports.IsSupplyPlan(action) {
		return postgres.ApplySupplyPlan, true
	}
	if model.FleetPlan(action) {
		return r.fleet.Apply, true
	}
	if action == postgres.RollbackAction {
		return r.deployment.ApplyRollback, true
	}
	if handler, ok := r.edge.Lookup(action); ok {
		return handler, true
	}
	return r.HierarchyActions.Lookup(action)
}

type rolloutStore struct{ store *postgres.Store }

func (s rolloutStore) Update(ctx context.Context, app rollout.Application, run func(*domainrelease.State) error) error {
	return s.store.UpdateRollout(ctx, app.Scope, app.ID, run)
}

func (s rolloutStore) StartRollout(ctx context.Context, app rollout.Application, plan domainrelease.Plan) error {
	return s.store.StartAdoptableRollout(ctx, app.Scope, app.ID, plan)
}

func NewReleaseWorker(store *postgres.Store, approved rollout.Approval, dispatch rollout.Dispatch) (rollout.Worker, error) {
	if store == nil || approved == nil || dispatch == nil {
		return rollout.Worker{}, errcode.REQ006
	}
	return rollout.Worker{Approval: approved, Dispatch: dispatch, Store: rolloutStore{store}}, nil
}

func releaseSourceIntake(ctx context.Context, releases ReleaseDependencies, actor ports.Principal, ids ports.IDSource) (*cpipc.Server, error) {
	materialize := releases.SupplyIntake != nil
	headIntake := cpipc.GitHubLookupHandlers{
		Begin: func(ctx context.Context, key ports.GitHubLookupKey) (ports.GitHubLookupFence, error) {
			return releases.Store.BeginGitHubLookup(ctx, releases.Installation, actor, key)
		},
		Complete: func(ctx context.Context, head ports.GitHubHeadObservation) (ports.GitHubLookupResult, error) {
			return releases.Store.AdmitGitHubBuildHead(ctx, releases.Installation, actor, head, ids, materialize)
		},
	}
	if releases.SupplyIntake == nil {
		return cpipc.StartGitHubIntake(ctx, releases.GitHubIntake, headIntake)
	}
	source, err := releases.Store.NewSupplyIntake(releases.Installation, actor, ids, releases.SupplyIntake.OCIVerifier)
	if err != nil {
		return nil, err
	}
	return cpipc.StartSupplyIntake(ctx, releases.GitHubIntake, headIntake, cpipc.SupplyHandlers{
		Load: source.Load, Finalize: source.Finalize,
	})
}
