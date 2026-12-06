package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func (s workEvidenceStore) shifting(ctx context.Context, tx *postgres.SigningStepTx, e postgres.ManagedStepEvidence) ([]byte, error) {
	if !e.HasShift || e.Shift.ID != e.Resource || e.Shift.Generation != e.Generation || e.Shift.Step != e.Lease.Key.Step {
		return nil, trust.ErrDenied
	}
	if err := s.checkShiftOrder(ctx, tx, e); err != nil {
		return nil, err
	}
	expected, err := s.approvedRouteBaseline(ctx, tx, e)
	if err != nil {
		return nil, err
	}
	item, uplink, err := s.readyShiftWorkload(ctx, tx, e)
	if err != nil {
		return nil, err
	}
	backend := runtime.RouteWorkBackend{Server: item.Server, Address: uplink}
	bound, err := shiftBinding(ctx, tx, e, item.Server)
	if err != nil {
		return nil, err
	}
	if bound {
		backend.Revision, backend.Placement, backend.Target = e.Revision, e.Placement, item.Target
	}
	backends, err := s.shiftBackends(ctx, tx, e, backend)
	if err != nil {
		return nil, err
	}
	raw, _, err := dockerRouteInput(e.Shift, backends, expected)
	return raw, err
}

// readyShiftWorkload verifies the slot's prepared candidate from its node
// receipt and returns the uplink its sustained readiness reports.
func (s workEvidenceStore) readyShiftWorkload(ctx context.Context, tx *postgres.SigningStepTx,
	e postgres.ManagedStepEvidence) (postgres.ShiftWorkload, netip.AddrPort, error) {
	item, err := tx.ShiftWorkload(ctx, e)
	if err != nil {
		return postgres.ShiftWorkload{}, netip.AddrPort{}, err
	}
	node, err := tx.Agent(item.Agent).Identity(ctx)
	if err != nil {
		return postgres.ShiftWorkload{}, netip.AddrPort{}, err
	}
	if item.Target != node.Target || item.Enrollment != node.Enrollment || node.Trust != uint64(e.Lease.Key.TrustGeneration) ||
		item.Generation != e.ApplicationGeneration {
		return postgres.ShiftWorkload{}, netip.AddrPort{}, trust.ErrDenied
	}
	prepare := e
	prepare.Resource, prepare.Target, prepare.Agent = e.Service, item.Target, item.Agent
	prepare.Fence, prepare.Enrollment = item.Fence+1, item.Enrollment
	prepared, ok := verifyPriorWork(s.installation, prepare, node.PublicKey, item.Receipt)
	step := item.Step
	if !ok || prepared.Operation != item.Operation || prepared.Step != step || prepared.Fence != item.Fence || prepared.Generation != item.Generation ||
		!ensuresRevision(prepared, e, e.RestartOrdinal) ||
		!bytes.Equal(prepared.Input.GetEnsureRevision().GetImage().GetDigest(), e.ImageDigest[:]) {
		return postgres.ShiftWorkload{}, netip.AddrPort{}, trust.ErrDenied
	}
	candidate := readyCandidate{
		Operation: prepared.Operation, Agent: item.Agent, Resource: e.Service, Revision: e.Revision, Prepared: step,
		WorkDigest: prepared.WorkDigest, ImageDigest: e.ImageDigest, Generation: work.Generation(item.Generation),
		RestartOrdinal: e.RestartOrdinal,
	}
	reports, err := tx.ReadinessReportsFor(ctx, item.Operation, step, item.Target)
	if err != nil {
		return postgres.ShiftWorkload{}, netip.AddrPort{}, err
	}
	uplink, ready := sustainedReadiness(reports, node.PublicKey, candidate, e.Limits.MinReady, time.Now())
	approved, err := netip.ParseAddr(item.Address)
	if err != nil || !ready || uplink.Addr() != approved {
		return postgres.ShiftWorkload{}, netip.AddrPort{}, trust.ErrDenied
	}
	return item, uplink, nil
}

// shiftBinding reports whether the route binds the backend to its revision.
// A re-signed shift keeps the binding of its own earlier input.
func shiftBinding(ctx context.Context, tx *postgres.SigningStepTx, e postgres.ManagedStepEvidence, server work.ID) (bool, error) {
	bound, err := tx.EdgeRouteBinding(ctx, e.Shift)
	if err != nil {
		return false, err
	}
	if len(e.Signature) != 0 {
		previous := new(agentwire.WorkInput)
		if agentwire.Decode(e.Input, previous) != nil {
			return false, trust.ErrDenied
		}
		ownBound, found := ownRouteBinding(previous, server)
		if !found || (e.Replicas <= 1 && len(previous.GetApplyRoute().GetBackends()) != 1) {
			return false, trust.ErrDenied
		}
		bound = bound && ownBound
	}
	return bound, nil
}

// shiftBackends rebuilds the approved backend set. Another slot's backend is
// carried only from the edge's verified successful completion of the latest
// route work, so the signer never approves a backend it cannot trace to an
// earlier signed approval of an active slot.
func (s workEvidenceStore) shiftBackends(ctx context.Context, tx *postgres.SigningStepTx, e postgres.ManagedStepEvidence,
	backend runtime.RouteWorkBackend) ([]runtime.RouteWorkBackend, error) {
	var carried postgres.CarriedRoute
	if e.Replicas > 1 {
		var err error
		if carried, err = tx.CarriedDockerRoute(ctx, e); err != nil {
			return nil, err
		}
	}
	if carried.Found {
		succeeded, err := s.verifyRouteTerminal(ctx, tx, e.Lease.Key.TrustGeneration, e.Lease.Key.OrganizationID,
			e.Project, e.Environment, e.Shift.ID, carried.Prior)
		if err != nil || !succeeded || carried.Prior.Target != e.Shift.Target || carried.Prior.Agent != e.Shift.Agent {
			return nil, trust.ErrDenied
		}
	}
	backends, err := routeShiftBackends(e.Replicas, e.Placement, backend, carried)
	if err != nil {
		return nil, trust.ErrDenied
	}
	return backends, nil
}

// ownRouteBinding finds the shifting host's backend in an earlier attempt and
// reports whether it carried a binding.
func ownRouteBinding(input *agentwire.WorkInput, server work.ID) (bool, bool) {
	for _, endpoint := range input.GetApplyRoute().GetBackends() {
		if endpoint.GetUid() == server.String() {
			return endpoint.GetRevisionId() != "", true
		}
	}
	return false, false
}

type routeShiftLedger interface {
	RouteShiftReceipt(context.Context, postgres.ManagedStepEvidence, bool) (postgres.SignedRouteShift, bool, error)
	CertifiedKeys(context.Context, work.ID, uint64, uint64) ([][ed25519.PublicKeySize]byte, error)
}

// A completed shift can outlive its enrollment, but only the same edge
// identity at the approved target can carry that result forward.
func (s workEvidenceStore) checkedRouteShift(ctx context.Context, tx routeShiftLedger, e postgres.ManagedStepEvidence,
	current bool) (priorWork, error) {
	stored, found, err := tx.RouteShiftReceipt(ctx, e, current)
	if err != nil || (!current && !found) {
		return priorWork{}, err
	}
	if !found || stored.Agent != e.Shift.Agent || stored.Target != e.Shift.Target ||
		stored.Trust == 0 || stored.Trust > uint64(e.Lease.Key.TrustGeneration) ||
		stored.Enrollment == 0 || stored.Enrollment > e.Shift.Enrollment {
		return priorWork{}, trust.ErrDenied
	}
	keys, err := tx.CertifiedKeys(ctx, stored.Agent, stored.Trust, stored.Enrollment)
	if err != nil {
		return priorWork{}, err
	}
	edge := e
	edge.Resource, edge.Target, edge.Agent = e.Shift.ID, e.Shift.Target, e.Shift.Agent
	edge.Lease.Key.TrustGeneration = work.Generation(stored.Trust)
	edge.Enrollment, edge.Fence = stored.Enrollment, ^uint64(0)
	done, ok := verifyCompletedWork(s.installation, edge, keys, stored.Receipt, work.RoleEdge)
	operation := e.Shift.Operation
	if operation == (work.ID{}) {
		operation = work.ID(e.Lease.Key.OperationID)
	}
	if !ok || done.Input.GetApplyRoute() == nil || done.Operation != stored.Operation || done.Step != stored.Step ||
		done.WorkDigest != stored.Digest || done.Generation != stored.Generation || done.Fence != stored.Fence ||
		done.Sequence != stored.Sequence || (current && (done.Operation != operation ||
		done.Step != e.Shift.Step || done.Generation != e.Shift.Generation)) {
		return priorWork{}, trust.ErrDenied
	}
	return done, nil
}

func approvedRouteSet(ctx context.Context, tx *postgres.SigningStepTx, e postgres.ManagedStepEvidence) ([]postgres.DockerRouteShift, error) {
	shifts, err := tx.DockerRouteShifts(ctx, e)
	if err != nil {
		return nil, err
	}
	if uint64(len(shifts)) != uint64(e.Routes) {
		return nil, trust.ErrDenied
	}
	return shifts, nil
}

func (s workEvidenceStore) checkShiftOrder(ctx context.Context, tx *postgres.SigningStepTx, e postgres.ManagedStepEvidence) error {
	shifts, err := approvedRouteSet(ctx, tx, e)
	if err != nil {
		return err
	}
	for _, shift := range shifts {
		if shift == e.Shift {
			return nil
		}
		prior := e
		prior.Shift = shift
		if _, err := s.checkedRouteOnItsEdge(ctx, tx, prior, true); err != nil {
			return err
		}
	}
	return trust.ErrDenied
}

func (s workEvidenceStore) checkedRouteOnItsEdge(ctx context.Context, tx *postgres.SigningStepTx,
	e postgres.ManagedStepEvidence, current bool,
) (priorWork, error) {
	if _, err := tx.Agent(e.Shift.Agent).Identity(ctx); err != nil {
		return priorWork{}, err
	}
	return s.checkedRouteShift(ctx, tx, e, current)
}

func (s workEvidenceStore) approvedRouteBaseline(ctx context.Context, tx *postgres.SigningStepTx, step postgres.ManagedStepEvidence) (work.Digest, error) {
	prior, found, err := tx.RouteShiftReceipt(ctx, step, false)
	if err != nil || !found {
		return work.Digest{}, err
	}
	return s.routeBaselineFor(ctx, tx, step, prior, func() error {
		_, err := s.checkedRouteShift(ctx, tx, step, false)
		return err
	})
}

func (s workEvidenceStore) directRouteBaseline(ctx context.Context, tx *postgres.SigningStepTx, step postgres.ManagedStepEvidence) (work.Digest, error) {
	prior, found, err := tx.DirectRoutePredecessor(ctx, step)
	if err != nil || !found {
		return work.Digest{}, err
	}
	return s.routeBaselineFor(ctx, tx, step, prior, func() error {
		if prior.Target != step.Shift.Target || prior.Agent != step.Shift.Agent {
			return errcode.RUN002
		}
		_, err := s.verifyRouteTerminal(ctx, tx, step.Lease.Key.TrustGeneration, step.Lease.Key.OrganizationID,
			step.Project, step.Environment, step.Shift.ID, prior)
		return err
	})
}

func (s workEvidenceStore) verifyRouteTerminal(ctx context.Context, tx routeShiftLedger, trustGeneration work.Generation,
	org, project, environment, route work.ID, prior postgres.SignedRouteShift,
) (bool, error) {
	if prior.Trust == 0 || prior.Trust > uint64(trustGeneration) || prior.Enrollment == 0 || len(prior.Receipt.Signature) == 0 {
		return false, errcode.RUN002
	}
	keys, err := tx.CertifiedKeys(ctx, prior.Agent, prior.Trust, prior.Enrollment)
	if err != nil {
		return false, err
	}
	report, ok := settledReceipt(receiptScope{Installation: s.installation, Organization: org, Project: project,
		Environment: environment, Resource: route, Target: prior.Target, Agent: prior.Agent, Role: work.RoleEdge},
		keys, prior.Receipt.Input, prior.Receipt.SigningBytes, prior.Receipt.Signature)
	if !ok || report.OperationId != prior.Operation.String() || report.Step != uint32(prior.Step) ||
		!bytes.Equal(report.WorkDigest, prior.Digest[:]) || report.ResourceGeneration != prior.Generation ||
		report.ResourceFence != prior.Fence || report.Sequence != prior.Sequence ||
		report.EnrollmentGeneration != prior.Enrollment || report.TrustGeneration != prior.Trust {
		return false, errcode.RUN002
	}
	return succeeded(report), nil
}

func (s workEvidenceStore) routeBaselineFor(ctx context.Context, tx *postgres.SigningStepTx, step postgres.ManagedStepEvidence,
	prior postgres.SignedRouteShift, settled func() error,
) (work.Digest, error) {
	baseline, err := tx.RouteBaseline(ctx, step)
	if errors.Is(err, postgres.ErrNotFound) || (err == nil && baseline.Evidence.Fence < prior.Fence) {
		return work.Digest{}, settled()
	}
	if err != nil {
		return work.Digest{}, err
	}
	e := baseline.Evidence
	if e.Operation != prior.Operation || e.Fence != prior.Fence || e.PreviousAgent != prior.Agent ||
		e.PreviousWork != prior.Digest || e.Generation != prior.Generation || e.Agent != step.Shift.Agent ||
		e.Target != step.Shift.Target || e.Resource != step.Shift.ID || e.Application != step.Application ||
		e.Scope.InstallationID != s.installation || e.Scope.OrganizationID != step.Lease.Key.OrganizationID ||
		e.Scope.ProjectID != step.Project || e.Scope.EnvironmentID != step.Environment ||
		e.Trust != uint64(step.Lease.Key.TrustGeneration) || e.Enrollment != step.Shift.Enrollment ||
		prior.Target != step.Shift.Target || e.Fence >= step.Fence || e.RouteDigest == (work.Digest{}) ||
		!bytes.Equal(prior.Receipt.Input, baseline.PreviousInput) {
		return work.Digest{}, trust.ErrDenied
	}
	input, err := tx.RouteBaselineReview(ctx, step, baseline)
	if err != nil {
		return work.Digest{}, trust.ErrDenied
	}
	seen, err := verifyTransitionReview(input)
	if err != nil || seen.RouteDigest != e.RouteDigest || seen.RouteWorkloads != e.RouteWorkloads ||
		seen.RouteWorkloadAgents != e.RouteWorkloadAgents {
		return work.Digest{}, trust.ErrDenied
	}
	if err := tx.UseTransitionBaseline(baseline); err != nil {
		return work.Digest{}, err
	}
	return seen.RouteDigest, nil
}

func (s workEvidenceStore) checkRouteChange(ctx context.Context, tx *postgres.SigningStepTx, req ports.RouteTransitionCheck,
	history postgres.RouteTransitionHistory,
) error {
	if !history.HasLatest && !history.Adopted {
		return nil
	}
	verify := func(prior postgres.SignedRouteShift) (bool, error) {
		if prior.Target != history.Target {
			return false, errcode.RUN002
		}
		return s.verifyRouteTerminal(ctx, tx, history.Trust, req.Scope.OrganizationID,
			req.Scope.ProjectID, req.Scope.EnvironmentID, req.Route, prior)
	}
	if req.ProfileChange && history.Adopted {
		success, err := verify(history.UsedBy)
		if err != nil || !success {
			return errcode.RUN002
		}
	}
	if !req.ProfileChange && history.Adopted && history.UsedBy.Operation == (work.ID{}) &&
		history.Latest.Operation == history.PreviousOperation && history.Latest.Fence == history.PreviousFence &&
		history.Latest.Target == history.Target {
		return nil
	}
	_, err := verify(history.Latest)
	return err
}
