package bootstrap

import (
	"bytes"
	"context"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
)

func (s workEvidenceStore) shifting(ctx context.Context, tx *postgres.SigningStepTx, e postgres.ManagedStepEvidence,
	edgeKey [32]byte) ([]byte, error) {
	if !e.HasShift || e.Shift.ID != e.Resource || e.Shift.Generation != e.Generation || e.Shift.Step != e.Lease.Key.Step {
		return nil, trust.ErrDenied
	}
	if err := s.checkShiftOrder(ctx, tx, e); err != nil {
		return nil, err
	}
	if _, err := s.checkedRouteShift(ctx, tx, e, edgeKey, false); err != nil {
		return nil, err
	}
	item, err := tx.ShiftWorkload(ctx, e)
	if err != nil {
		return nil, err
	}
	node, err := tx.Agent(item.Agent).Identity(ctx)
	if err != nil {
		return nil, err
	}
	if item.Target != node.Target || item.Enrollment != node.Enrollment || node.Trust != uint64(e.Lease.Key.TrustGeneration) ||
		item.Generation != e.ApplicationGeneration {
		return nil, trust.ErrDenied
	}
	prepare := e
	prepare.Resource, prepare.Target, prepare.Agent = e.Service, item.Target, item.Agent
	prepare.Fence, prepare.Enrollment = item.Fence+1, item.Enrollment
	prepared, ok := verifyPriorWork(s.installation, prepare, node.PublicKey, item.Receipt)
	step := postgres.RolloutStep(e.LogicalStep, postgres.StagePrepare)
	if !ok || prepared.Operation != work.ID(e.Lease.Key.OperationID) || prepared.Step != step || prepared.Fence != item.Fence || prepared.Generation != item.Generation ||
		!ensuresRevision(prepared, e, e.RestartOrdinal) ||
		!bytes.Equal(prepared.Input.GetEnsureRevision().GetImage().GetDigest(), e.ImageDigest[:]) {
		return nil, trust.ErrDenied
	}
	candidate := readyCandidate{
		Operation: prepared.Operation, Agent: item.Agent, Resource: e.Service, Revision: e.Revision, Prepared: step,
		WorkDigest: prepared.WorkDigest, ImageDigest: e.ImageDigest, Generation: work.Generation(item.Generation),
		RestartOrdinal: e.RestartOrdinal,
	}
	reports, err := tx.ReadinessReports(ctx, step, item.Target)
	if err != nil {
		return nil, err
	}
	uplink, ready := sustainedReadiness(reports, node.PublicKey, candidate, e.Limits.MinReady, time.Now())
	approved, err := netip.ParseAddr(item.Address)
	if err != nil || !ready || uplink.Addr() != approved {
		return nil, trust.ErrDenied
	}
	raw, _, err := dockerRouteInput(e.Shift, item.Server, uplink)
	return raw, err
}

// checkedRouteShift uses the edge key and work digest to establish whether
// the signed route change settled. Worker-written phase is not a verdict.
func (s workEvidenceStore) checkedRouteShift(ctx context.Context, tx *postgres.SigningStepTx, e postgres.ManagedStepEvidence,
	edgeKey [32]byte, current bool) (priorWork, error) {
	stored, found, err := tx.RouteShiftReceipt(ctx, e, current)
	if err != nil || (!current && !found) {
		return priorWork{}, err
	}
	edge := e
	edge.Resource, edge.Target, edge.Agent = e.Shift.ID, e.Shift.Target, e.Shift.Agent
	edge.Enrollment, edge.Fence = e.Shift.Enrollment, ^uint64(0)
	done, ok := verifyCompletedWork(s.installation, edge, edgeKey, stored.Receipt, work.RoleEdge)
	if !ok || done.Input.GetApplyRoute() == nil || done.Operation != stored.Operation || done.Step != stored.Step ||
		done.WorkDigest != stored.Digest || done.Generation != stored.Generation || done.Fence != stored.Fence ||
		done.Sequence != stored.Sequence || (current && (done.Operation != work.ID(e.Lease.Key.OperationID) ||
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
	if uint64(len(shifts)) != uint64(e.Routes) || (len(shifts) != 0) != e.HasShift {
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
	edge, err := tx.Agent(e.Shift.Agent).Identity(ctx)
	if err != nil {
		return priorWork{}, err
	}
	return s.checkedRouteShift(ctx, tx, e, edge.PublicKey, current)
}
