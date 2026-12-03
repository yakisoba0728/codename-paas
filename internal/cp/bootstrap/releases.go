package bootstrap

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/rest/release"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/policy"
	domainrelease "github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type SupplyIntakeConfig struct {
	OCIVerifier ports.OCIProofVerifier
}

type ReleaseDependencies struct {
	Store           *postgres.Store
	Identity        *postgres.IdentityStore
	Installation    work.ID
	CursorKey       work.Digest
	PlanKey         secretvalue.Value
	StepUp          ports.StepUpAuthenticator
	Confirmation    plans.Confirmation
	Held            deploy.HeldRows
	GitHubIntake    cpipc.Endpoint
	SupplyIntake    *SupplyIntakeConfig
	GitHubPrincipal ports.SubjectID
}

func StartReleaseAPI(ctx context.Context, config APIConfig, deps APIDependencies, releases ReleaseDependencies) (*API, error) {
	if releases.Store == nil || releases.Identity == nil || deps.Identity == nil {
		return nil, errcode.REQ006
	}
	if releases.SupplyIntake != nil && releases.GitHubIntake == (cpipc.Endpoint{}) {
		return nil, cpipc.ErrConfig
	}
	deployments := postgres.DeploymentStore{SourceIntake: releases.SupplyIntake != nil}
	backing := postgres.NewPlanStore(releases.Identity, postgres.PlanEvaluator(deployments.Evaluate))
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
	planner, err := plans.New(plans.Repository(releases.Identity), stores, stores.Registry(rollbackRegistry{deployments}), log, now, id.Random{},
		releases.StepUp, releases.Confirmation, releases.PlanKey)
	if err != nil {
		return nil, err
	}
	ops := &release.PlanOperations{Service: planner, Reader: release.PlanReader(releases.Store), Installation: releases.Installation}
	deps.PlanOperations = ops
	if config.WebhookAddress != "" {
		deps.ReceiveWebhook = func(ctx context.Context, delivery ports.GitHubDelivery) (bool, error) {
			return releases.Store.ReceiveGitHub(ctx, releases.Installation, delivery)
		}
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
	all := &API{ManagementAddress: api.ManagementAddress, WebhookAddress: api.WebhookAddress, done: make(chan struct{})}
	go func() {
		defer close(all.done)
		finished := make(chan error, 2)
		go func() { finished <- api.Wait() }()
		go func() { finished <- ipc.Wait() }()
		first := <-finished
		cancel()
		all.err = errors.Join(first, <-finished)
	}()
	return all, nil
}

type rollbackRegistry struct{ deployment postgres.DeploymentStore }

func (r rollbackRegistry) Lookup(action model.Action) (ports.PlanHandler, bool) {
	if action == postgres.RollbackAction {
		return r.deployment.ApplyRollback, true
	}
	return nil, false
}

type rolloutStore struct{ store *postgres.Store }

func (s rolloutStore) Update(ctx context.Context, app rollout.Application, run func(*domainrelease.State) error) error {
	return s.store.UpdateRollout(ctx, app.Scope, app.ID, run)
}

func NewReleaseWorker(store *postgres.Store, approved rollout.Approval, dispatch rollout.Dispatch) (rollout.Worker, error) {
	if store == nil || approved == nil || dispatch == nil {
		return rollout.Worker{}, errcode.REQ006
	}
	return rollout.Worker{Approval: approved, Dispatch: dispatch, Store: rolloutStore{store}}, nil
}

func releaseSourceIntake(ctx context.Context, releases ReleaseDependencies, actor ports.Principal, ids ports.IDSource) (*cpipc.Server, error) {
	admit := releases.Store.GitHubBuildIntake(ids)
	if releases.SupplyIntake != nil {
		admit = releases.Store.GitHubSourceIntake(ids)
	}
	headIntake := cpipc.GitHubLookupHandlers{
		Begin: func(ctx context.Context, key ports.GitHubLookupKey) (ports.GitHubLookupFence, error) {
			return releases.Store.BeginGitHubLookup(ctx, releases.Installation, actor, key)
		},
		Complete: func(ctx context.Context, head ports.GitHubHeadObservation) (ports.GitHubLookupResult, error) {
			return releases.Store.AdmitGitHubHead(ctx, releases.Installation, actor, head, ids, admit)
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
