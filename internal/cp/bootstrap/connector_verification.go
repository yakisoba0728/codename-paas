package bootstrap

import (
	"context"
	"math"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/rest"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func approvedConnectorBinding(ctx context.Context, tx *postgres.AgentTx, org, target work.ID, capabilities []string) (string, error) {
	first := slices.IndexFunc(capabilities, agentwire.IsGatewayBindingCapability)
	if first < 0 || slices.ContainsFunc(capabilities[first+1:], agentwire.IsGatewayBindingCapability) {
		return "", nil
	}
	bindings, err := tx.ClusterGatewayBindings(ctx, target)
	if err != nil {
		return "", err
	}
	offered := capabilities[first]
	for _, binding := range bindings {
		if bindingCapability(org, target, binding) == offered {
			return offered, nil
		}
	}
	return "", nil
}

func bindingCapability(org, target work.ID, binding postgres.ClusterGatewayBinding) string {
	return agentwire.GatewayBindingCapability(org, target, binding.Namespace, binding.GatewayNamespace, binding.GatewayName, binding.Listener)
}

func (a agentAuthorityTx) checkClusterBinding(ctx context.Context, session work.ID) error {
	binding, err := a.tx.ClusterBindingCapability(ctx, session)
	if err != nil {
		return err
	}
	approved, err := approvedConnectorBinding(ctx, a.tx, a.scope.Org, a.row.Target, []string{binding})
	if err == nil && approved == "" {
		return cpipc.ErrDenied
	}
	return err
}

func (a agentAuthorityTx) verifyCluster(ctx context.Context, req cpipc.AgentRequest) error {
	report := new(agentwire.Observation)
	if !a.isConnector() || agentwire.Decode(req.Frame, report) != nil {
		return cpipc.ErrDenied
	}
	verified, found := agentwire.ClusterVerificationStatus(report)
	proof := report.GetReportProof()
	observed := report.GetObservedAt().AsTime()
	if !found || report.GetObservedGeneration() != 0 || report.GetObservedAt().CheckValid() != nil ||
		report.Sequence == 0 || report.Sequence > math.MaxInt64 || proof.GetReportSequence() != report.Sequence ||
		observed.After(a.now.Add(5*time.Second)) || a.now.Sub(observed) >= agentwire.ClusterVerificationMaxAge ||
		!a.verifyReport(report, proof, req.Session) {
		return cpipc.ErrDenied
	}
	state, err := a.tx.Checkpoint(ctx, a.row)
	if err != nil {
		return err
	}
	if proof.GetJournalCounter() != state.Counter || req.Session != state.Session {
		return cpipc.ErrDenied
	}
	if err := a.checkClusterBinding(ctx, req.Session); err != nil {
		return err
	}
	return a.tx.RecordClusterVerification(ctx, req.Session, report.Sequence, observed, verified)
}

func resolveClusterVerification(store *postgres.Store, installation work.ID) rest.ClusterResolver {
	return func(ctx context.Context, principal ports.Principal, org, cluster work.ID) (rest.ClusterBinding, error) {
		scope, err := model.NewTenantScope(principal, work.ScopeOrganization, model.ScopeRef{
			InstallationID: installation, OrganizationID: org,
		})
		if err != nil {
			return rest.ClusterBinding{}, errcode.RES001
		}
		evidence, err := store.ClusterVerification(ctx, scope, cluster, time.Now().Add(-agentwire.ClusterVerificationMaxAge))
		if err != nil {
			return rest.ClusterBinding{}, err
		}
		want := bindingCapability(org, evidence.Target, evidence.Binding)
		if want == "" || evidence.Agent == (work.ID{}) || want != evidence.Capability || evidence.Checked.IsZero() {
			return rest.ClusterBinding{}, errcode.RUN002
		}
		target := runtime.TargetRef{Kind: work.RuntimeKubernetes, TargetID: evidence.Target, AgentID: evidence.Agent}
		return rest.ClusterBinding{OrganizationID: org, ClusterID: cluster, Target: target, CheckedAt: evidence.Checked,
			Verifier: observedClusterVerifier{target}}, nil
	}
}

type observedClusterVerifier struct{ target runtime.TargetRef }

func (v observedClusterVerifier) VerifyCluster(_ context.Context, target runtime.TargetRef) (runtime.CapabilitySet, error) {
	if target != v.target {
		return runtime.CapabilitySet{}, errcode.RES001
	}
	return runtime.CapabilitySet{Runtime: work.RuntimeKubernetes}, nil
}
