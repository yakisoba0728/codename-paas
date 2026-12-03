package bootstrap

import (
	"context"
	"encoding/json/v2"
	"time"

	kubeexec "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/cp/rest"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type clusterRegistration struct {
	Organization work.ID
	Cluster      work.ID
	Target       work.ID
	Connector    work.ID
	Account      kubeexec.ServiceAccount
	Routing      kubeexec.Config
	Evidence     kubeexec.Evidence
}

type clusterRegistrationKey struct {
	org, cluster work.ID
}

type clusterRegistry interface {
	FleetClusters(context.Context, ports.FleetQuery) ([]ports.FleetCluster, error)
	FleetTargets(context.Context, ports.FleetQuery) ([]ports.FleetTarget, error)
	FleetAgents(context.Context, ports.FleetQuery) ([]ports.FleetAgent, error)
}

type clusterVerifierFactory func(context.Context, clusterRegistration, runtime.TargetRef) (runtime.ClusterVerifier, error)

func configuredClusterResolver(path string, installation work.ID, store clusterRegistry) (rest.ClusterResolver, error) {
	registrations := make(map[clusterRegistrationKey]clusterRegistration)
	if path != "" {
		data, err := readAPISecret(path, 1<<20)
		if err != nil {
			return nil, err
		}
		var entries []clusterRegistration
		if err := json.Unmarshal(data, &entries, json.RejectUnknownMembers(true)); err != nil {
			return nil, errAPIConfiguration
		}
		for _, entry := range entries {
			key := clusterRegistrationKey{entry.Organization, entry.Cluster}
			if _, duplicate := registrations[key]; duplicate || key.org == (work.ID{}) || key.cluster == (work.ID{}) ||
				entry.Target == (work.ID{}) || entry.Connector == (work.ID{}) {
				return nil, errAPIConfiguration
			}
			registrations[key] = entry
		}
	}
	return clusterResolver(installation, store, registrations, func(ctx context.Context, entry clusterRegistration, target runtime.TargetRef) (runtime.ClusterVerifier, error) {
		routing := entry.Routing
		routing.Target, routing.Installation = target, installation
		routing.Evidence = func(context.Context, runtime.TargetRef) kubeexec.Evidence { return entry.Evidence }
		return kubeexec.OpenServiceAccount(ctx, entry.Account, routing)
	}), nil
}

func clusterResolver(installation work.ID, store clusterRegistry, registrations map[clusterRegistrationKey]clusterRegistration, open clusterVerifierFactory) rest.ClusterResolver {
	return func(ctx context.Context, principal ports.Principal, org, cluster work.ID) (rest.ClusterBinding, error) {
		scope, err := model.NewTenantScope(principal, work.ScopeOrganization, model.ScopeRef{InstallationID: installation, OrganizationID: org})
		if err != nil {
			return rest.ClusterBinding{}, errcode.RES001
		}
		clusters, err := store.FleetClusters(ctx, ports.FleetQuery{Scope: scope, ID: cluster, Limit: 1})
		if err != nil {
			return rest.ClusterBinding{}, err
		}
		if len(clusters) != 1 || clusters[0].ID != cluster {
			return rest.ClusterBinding{}, errcode.RES001
		}
		entry, configured := registrations[clusterRegistrationKey{org, cluster}]
		if !configured {
			return rest.ClusterBinding{}, errcode.RUN002
		}
		target, err := registeredClusterTarget(ctx, store, scope, entry)
		if err != nil {
			return rest.ClusterBinding{}, err
		}
		verifier, err := open(ctx, entry, target)
		if err != nil {
			return rest.ClusterBinding{}, errcode.New(errcode.RUN002, err)
		}
		return rest.ClusterBinding{OrganizationID: org, ClusterID: cluster, Target: target, Verifier: verifier}, nil
	}
}

func registeredClusterTarget(ctx context.Context, store clusterRegistry, scope ports.TenantScope, entry clusterRegistration) (runtime.TargetRef, error) {
	targets, err := store.FleetTargets(ctx, ports.FleetQuery{Scope: scope, ID: entry.Target, Limit: 1, Runtime: "kubernetes"})
	if err != nil {
		return runtime.TargetRef{}, err
	}
	if len(targets) != 1 || targets[0].ID != entry.Target || targets[0].Cluster != entry.Cluster || targets[0].Runtime != "kubernetes" {
		return runtime.TargetRef{}, errcode.RUN002
	}
	agents, err := store.FleetAgents(ctx, ports.FleetQuery{Scope: scope, ID: entry.Connector, Target: entry.Target, Limit: 1})
	if err != nil {
		return runtime.TargetRef{}, err
	}
	if len(agents) != 1 || agents[0].ID != entry.Connector || agents[0].Target.Cluster != entry.Cluster ||
		agents[0].Approved == nil || agents[0].Revoked != nil || agents[0].Expiry == nil || !agents[0].Expiry.After(time.Now()) {
		return runtime.TargetRef{}, errcode.RUN002
	}
	return runtime.TargetRef{Kind: work.RuntimeKubernetes, TargetID: entry.Target, AgentID: entry.Connector}, nil
}
