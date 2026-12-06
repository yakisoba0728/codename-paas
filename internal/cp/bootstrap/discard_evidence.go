package bootstrap

import (
	"bytes"
	"context"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// discardTarget reports whether a Drain proposes to retire this operation's
// own candidate. Such a retirement is a discard and never a normal drain,
// which refuses the candidate outright.
func discardTarget(evidence postgres.ManagedStepEvidence) bool {
	proposed, err := proposedRetirement(evidence.Input)
	return err == nil && evidence.Action != "planAppRestart" &&
		proposed == (retiredInstance{Revision: evidence.Revision, Ordinal: evidence.RestartOrdinal})
}

// discarding gathers the signer's own evidence for retiring a failed
// candidate: the node-signed receipts on the slot and the signed route work.
func (s workEvidenceStore) discarding(ctx context.Context, tx *postgres.SigningStepTx, evidence postgres.ManagedStepEvidence,
	publicKey [32]byte) (retiredInstance, error) {
	shifts, err := approvedRouteSet(ctx, tx, evidence)
	if err != nil {
		return retiredInstance{}, err
	}
	if err := tx.LockDiscardRoutes(ctx, shifts); err != nil {
		return retiredInstance{}, err
	}
	receipts, err := tx.PriorReceipts(ctx, evidence)
	if err != nil {
		return retiredInstance{}, err
	}
	routes, err := tx.DiscardRoutes(ctx, evidence.Target, shifts)
	if err != nil {
		return retiredInstance{}, err
	}
	for _, shift := range shifts {
		served, err := tx.LastCompletedRoute(ctx, shift)
		if err != nil {
			return retiredInstance{}, err
		}
		if !served.Found {
			continue
		}
		succeeded, err := s.verifyRouteTerminal(ctx, tx, evidence.Lease.Key.TrustGeneration, evidence.Lease.Key.OrganizationID,
			evidence.Project, evidence.Environment, shift.ID, served.Prior)
		if err != nil || !succeeded {
			return retiredInstance{}, trust.ErrDenied
		}
		routes.Served = append(routes.Served, served.Prior.Receipt.Input)
	}
	retired, ok := discardEvidence(s.installation, evidence, publicKey, receipts, routes)
	if !ok {
		return retiredInstance{}, trust.ErrDenied
	}
	return retired, nil
}

// discardEvidence decides whether a Drain may retire this operation's own
// failed candidate. Every fact comes from a receipt the workload node signed or
// from route work the signer signed. The worker's rollout state is not used.
//
//   - S-1 this operation prepared the instance on this slot.
//   - S-2 the instance is not the one serving from an earlier operation.
//   - S-3 no signed route work names the instance, and no route work is open.
//   - S-4 this operation never shifted the instance (S-3 covers its route work).
//   - S-5 the retirement fence follows the prepare receipt in the current
//     trust and enrollment generations (checked by verifyPriorWork).
func discardEvidence(installation work.ID, step postgres.ManagedStepEvidence, publicKey [32]byte,
	receipts []postgres.RestartReceipt, routes postgres.DiscardRouteRecord) (retiredInstance, bool) {
	candidate := retiredInstance{Revision: step.Revision, Ordinal: step.RestartOrdinal}
	if !discardTarget(step) || len(receipts) == 0 || routes.Pending || routes.Server == (work.ID{}) {
		return retiredInstance{}, false
	}
	prepared, ok := verifyPriorWork(installation, step, publicKey, receipts[0])
	if !ok || prepared.Operation != work.ID(step.Lease.Key.OperationID) || !matchesDockerPreparedStep(step, prepared.Step) ||
		!ensuresRevision(prepared, step, step.RestartOrdinal) ||
		!bytes.Equal(prepared.Input.GetEnsureRevision().GetImage().GetDigest(), step.ImageDigest[:]) {
		return retiredInstance{}, false
	}
	if servedBefore(installation, step, publicKey, receipts[1:], prepared.Operation, candidate) {
		return retiredInstance{}, false
	}
	for _, raw := range routes.Signed {
		if routeNames(raw, step, routes.Server, true) {
			return retiredInstance{}, false
		}
	}
	for _, raw := range routes.Served {
		if routeNames(raw, step, routes.Server, false) {
			return retiredInstance{}, false
		}
	}
	return candidate, true
}

// servedBefore reports whether an earlier operation started the same instance
// and no later retirement stopped it. Receipts are newest first. A receipt
// that does not verify proves nothing either way.
func servedBefore(installation work.ID, step postgres.ManagedStepEvidence, publicKey [32]byte,
	receipts []postgres.RestartReceipt, operation work.ID, candidate retiredInstance) bool {
	retired := false
	for _, stored := range receipts {
		done, ok := verifyPriorWork(installation, step, publicKey, stored)
		if !ok {
			continue
		}
		if done.Operation == operation {
			// This operation prepares a slot once, so another receipt of it is unexpected.
			return true
		}
		if gone := done.Input.GetRetireRevision(); gone != nil {
			if gone.GetRevisionId() == candidate.Revision.String() && gone.GetRestartOrdinal() == candidate.Ordinal {
				retired = true
			}
			continue
		}
		started := done.Input.GetEnsureRevision()
		if started.GetRevisionId() == candidate.Revision.String() && started.GetRestartOrdinal() == candidate.Ordinal && !retired {
			return true
		}
	}
	return false
}

// routeNames reports whether signed route work could route to the candidate.
// A bound backend names its revision and workload target. An unbound backend
// names only its host. In this operation's route work any unbound backend on
// the slot's host counts. In an earlier operation's completed route it is that
// operation's instance, which servedBefore already compares by receipt. A
// malformed input counts.
func routeNames(raw []byte, step postgres.ManagedStepEvidence, server work.ID, unboundOnHost bool) bool {
	input := new(agentwire.WorkInput)
	if agentwire.Decode(raw, input) != nil || input.GetApplyRoute() == nil {
		return true
	}
	for _, backend := range input.GetApplyRoute().GetBackends() {
		if backend.GetRevisionId() == "" {
			if unboundOnHost && backend.GetUid() == server.String() {
				return true
			}
			continue
		}
		if backend.GetRevisionId() == step.Revision.String() && backend.GetWorkloadTargetId() == step.Target.String() {
			return true
		}
	}
	return false
}

// notDiscarded refuses a shift once this operation signed the retirement of
// the same candidate on its workload target. It runs under the route lock a
// discard also takes, so the two are decided one at a time.
func (s workEvidenceStore) notDiscarded(ctx context.Context, tx *postgres.SigningStepTx, e postgres.ManagedStepEvidence) error {
	item, err := tx.ShiftWorkload(ctx, e)
	if err != nil {
		return err
	}
	retirements, err := tx.OperationRetirements(ctx, item.Target)
	if err != nil {
		return err
	}
	if discardedCandidate(retirements, retiredInstance{Revision: e.Revision, Ordinal: e.RestartOrdinal}) {
		return trust.ErrDenied
	}
	return nil
}

func discardedCandidate(retirements [][]byte, candidate retiredInstance) bool {
	for _, raw := range retirements {
		retired, err := proposedRetirement(raw)
		if err != nil || retired == candidate {
			return true
		}
	}
	return false
}
