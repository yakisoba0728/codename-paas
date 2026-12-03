package bootstrap

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type registryFixture struct {
	entry   clusterRegistration
	revoked bool
}

func (f *registryFixture) FleetClusters(_ context.Context, q ports.FleetQuery) ([]ports.FleetCluster, error) {
	if q.Scope.Ref().OrganizationID != f.entry.Organization || q.ID != f.entry.Cluster {
		return nil, nil
	}
	return []ports.FleetCluster{{FleetObject: ports.FleetObject{ID: f.entry.Cluster}}}, nil
}

func (f *registryFixture) FleetTargets(_ context.Context, q ports.FleetQuery) ([]ports.FleetTarget, error) {
	if q.Scope.Ref().OrganizationID != f.entry.Organization || q.ID != f.entry.Target {
		return nil, nil
	}
	return []ports.FleetTarget{{FleetObject: ports.FleetObject{ID: f.entry.Target}, Runtime: "kubernetes",
		FleetTargetRef: ports.FleetTargetRef{Cluster: f.entry.Cluster}}}, nil
}

func (f *registryFixture) FleetAgents(_ context.Context, q ports.FleetQuery) ([]ports.FleetAgent, error) {
	if q.Scope.Ref().OrganizationID != f.entry.Organization || q.ID != f.entry.Connector || q.Target != f.entry.Target || q.Role != "cluster-connector" {
		return nil, nil
	}
	now := time.Now()
	record := ports.FleetAgent{FleetObject: ports.FleetObject{ID: f.entry.Connector}, Approved: &now, Expiry: new(now.Add(time.Hour)),
		Target: ports.FleetTargetRef{Cluster: f.entry.Cluster}}
	if f.revoked {
		record.Revoked = &now
	}
	return []ports.FleetAgent{record}, nil
}

type verifyClusterFixture struct{}

func (verifyClusterFixture) VerifyCluster(context.Context, runtime.TargetRef) (runtime.CapabilitySet, error) {
	return runtime.CapabilitySet{Runtime: work.RuntimeKubernetes}, nil
}

func TestProductionClusterResolverUsesCurrentTenantConnector(t *testing.T) {
	entry := clusterRegistration{Organization: work.ID{1}, Cluster: work.ID{2}, Target: work.ID{3}, Connector: work.ID{4}}
	store := &registryFixture{entry: entry}
	subject, err := model.NewSubject(model.SubjectID{10}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	registrations := map[clusterRegistrationKey]clusterRegistration{{entry.Organization, entry.Cluster}: entry}
	resolve := clusterResolver(work.ID{6}, store, registrations, func(_ context.Context, _ clusterRegistration, target runtime.TargetRef) (runtime.ClusterVerifier, error) {
		calls++
		if target.TargetID != entry.Target || target.AgentID != entry.Connector || target.Kind != work.RuntimeKubernetes {
			t.Fatalf("verifier bound to unexpected target: %+v", target)
		}
		return verifyClusterFixture{}, nil
	})
	binding, err := resolve(t.Context(), subject, entry.Organization, entry.Cluster)
	if err != nil || binding.Verifier == nil || calls != 1 {
		t.Fatalf("active connector was not resolved: %+v %v", binding, err)
	}
	if _, err := resolve(t.Context(), subject, work.ID{11}, entry.Cluster); !errors.Is(err, errcode.RES001) {
		t.Fatalf("another organization resolved: %v", err)
	}
	store.revoked = true
	if _, err := resolve(t.Context(), subject, entry.Organization, entry.Cluster); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("revoked connector resolved: %v", err)
	}
	delete(registrations, clusterRegistrationKey{entry.Organization, entry.Cluster})
	if _, err := resolve(t.Context(), subject, entry.Organization, entry.Cluster); !errors.Is(err, errcode.RUN002) || calls != 1 {
		t.Fatalf("unconfigured connector result: %v, calls=%d", err, calls)
	}
}
