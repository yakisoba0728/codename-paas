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
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/policy"
	domainrelease "github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/domain/routing"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

type ReleaseDependencies struct {
	TailnetRedeemer ports.TailnetJoinRedeemer
	RouteTXT        ports.VerifyRouteTXT
	Store           *postgres.Store
	Identity        *postgres.IdentityStore
	Installation    work.ID
	CursorKey       work.Digest
	PlanKey         secretvalue.Value
	StepUp          ports.StepUpAuthenticator
	Confirmation    plans.Confirmation
	Held            deploy.HeldRows
	GitHubIntake    cpipc.Endpoint
	GitHubPrincipal ports.SubjectID
}

func StartReleaseAPI(ctx context.Context, config APIConfig, deps APIDependencies, releases ReleaseDependencies) (*API, error) {
	if releases.Store == nil || releases.Identity == nil || deps.Identity == nil {
		return nil, errcode.REQ006
	}
	deployments := postgres.DeploymentStore{}
	if releases.RouteTXT == nil {
		resolver, err := egress.DNSResolver(netip.MustParseAddr("1.1.1.1"))
		if err != nil {
			return nil, err
		}
		observe := routing.ObserveTXT(egress.AuthoritativeTXT{Recursive: resolver}, resolver)
		releases.RouteTXT = func(ctx context.Context, claim ports.HostClaim, token ports.PendingTXT, now time.Time) error {
			return routing.VerifyPendingHost(ctx, claim, token, observe, now)
		}
	}
	configurations := postgres.EdgeConfiguration{RouteTXT: releases.RouteTXT}
	backing := postgres.NewPlanStore(releases.Identity, func(ctx context.Context, tx ports.TenantTx, action model.Action,
		resource ports.ScopedResource, input json.RawMessage) (postgres.PlanEvaluation, error) {
		if plans.EdgeConfiguration(action) {
			return configurations.Evaluate(ctx, tx, action, resource, input)
		}
		return deployments.Evaluate(ctx, tx, action, resource, input)
	})
	configurations.Plans = backing
	held := releases.Held
	if held == nil {
		held = postgres.DeploymentHolds{}
	}
	stores := deploy.Store{Deployments: deployments, Held: held, Plans: plans.Store(backing)}
	log := audit.New(audit.Writer(releases.Identity), func(action model.Action) bool {
		_, known := policy.Lookup(action)
		return known
	})
	now := clock.Real{}
	planner, err := plans.New(plans.Repository(releases.Identity), stores, stores.Registry(rollbackRegistry{deployment: deployments, fallback: configurations}), log, now, id.Random{},
		releases.StepUp, releases.Confirmation, releases.PlanKey)
	if err != nil {
		return nil, err
	}
	ops := &release.PlanOperations{Service: planner, Reader: release.PlanReader(releases.Store), Installation: releases.Installation}
	deps.PlanOperations = ops
	deps.Edge = &rest.EdgeServices{Inventory: backing, Specs: backing, ConfigurationTarget: backing.ConfigurationTarget, Installation: releases.Installation, CursorKey: releases.CursorKey, Clock: now}
	if releases.TailnetRedeemer != nil {
		deps.Edge.TailnetClaim = func(ctx context.Context, scope ports.TenantScope, session ports.HumanSession,
			server work.ID, operation model.OperationID, proof ports.StepUpToken) (secretvalue.Value, time.Time, error) {
			admission, err := releases.Identity.AdmitTailnetJoin(ctx, scope, session, server, operation, proof, releases.StepUp)
			if err != nil {
				return secretvalue.Value{}, time.Time{}, err
			}
			return releases.TailnetRedeemer(ctx, admission)
		}
	}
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
	if config.WebhookAddress == "" {
		return StartAPI(ctx, config, deps)
	}
	return startReleaseWebhookAPI(ctx, config, deps, releases)
}

func startReleaseWebhookAPI(ctx context.Context, config APIConfig, deps APIDependencies, releases ReleaseDependencies) (*API, error) {
	actor, err := model.NewSubject(releases.GitHubPrincipal, model.SubjectSystem)
	if err != nil {
		return nil, err
	}
	run, cancel := context.WithCancel(ctx)
	ids := id.Random{}
	admit := releases.Store.GitHubBuildIntake(ids)
	ipc, err := cpipc.StartGitHubIntake(run, releases.GitHubIntake, func(ctx context.Context, head ports.GitHubHeadObservation) (bool, error) {
		return releases.Store.AdmitGitHubHead(ctx, releases.Installation, actor, head, ids, admit)
	})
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

type rollbackRegistry struct {
	deployment postgres.DeploymentStore
	fallback   ports.PlanRegistry
}

func (r rollbackRegistry) Lookup(action model.Action) (ports.PlanHandler, bool) {
	if action == postgres.RollbackAction {
		return r.deployment.ApplyRollback, true
	}
	return r.fallback.Lookup(action)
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
