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
	if !e.HasShift || e.Routes != 1 || e.Shift.ID != e.Resource || e.Shift.Generation != e.Generation {
		return nil, trust.ErrDenied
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
	step := postgres.RolloutStep(e.Lease.Key.Step, postgres.StagePrepare)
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
		done.Step != postgres.RolloutStep(e.Lease.Key.Step, postgres.StageShift) || done.Generation != e.Shift.Generation)) {
		return priorWork{}, trust.ErrDenied
	}
	return done, nil
}
