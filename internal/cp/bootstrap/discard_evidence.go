package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// discardTarget reports whether a Drain proposes to retire this operation's
// own candidate. Such a retirement is a discard and never a normal drain,
// which refuses the candidate outright.
// stepSignable reports whether a step may be signed under the authority it
// carries now. A revoked principal or an operation that never shifted stops
// every step but the retirement of the run's own failed candidate. That retirement is a system compensation: it goes ahead on the
// original approval and the discard evidence (D-012, E2E-09 ruling).
func stepSignable(evidence postgres.ManagedStepEvidence) bool {
	return evidence.CurrentAuthority || (evidence.Stage == postgres.StageDrain && discardTarget(evidence))
}

// sessionPolicy checks the generation a step is signed with. A step with its
// current authority carries the operation's current generation. A discard
// signed without it carries the generation the node's session is bound to, so
// a changed policy does not leave the failed candidate behind (failed-candidate
// follow-up ruling R-1). The original approval still bounds the discard.
func sessionPolicy(evidence postgres.ManagedStepEvidence, node postgres.AgentIdentityRow) bool {
	return evidence.CurrentAuthority || evidence.Policy == node.Policy
}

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
	records, err := tx.InstanceHistory(ctx, evidence)
	if err != nil {
		return retiredInstance{}, err
	}
	history, err := s.instanceEvents(ctx, tx, evidence, records)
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
	retired, ok := discardEvidence(s.installation, evidence, publicKey, receipts, history, routes)
	if !ok {
		return retiredInstance{}, trust.ErrDenied
	}
	return retired, nil
}

// discardEvidence decides whether a Drain may retire this operation's own
// failed candidate. Every fact comes from a receipt the workload node signed or
// from route work the signer signed. The worker's rollout state is not used.
//
//   - S-1 this operation prepared the instance on this slot. A completion
//     with a failure code counts, since a failed Prepare can leave it behind.
//   - S-2 no other operation's signed work may have started the instance
//     without a later verified retirement, and no served route names it.
//   - S-3 no signed route work names the instance, and no route work is open.
//   - S-4 this operation never shifted the instance (S-3 covers its route work).
//   - S-5 the retirement fence follows the prepare receipt in the current
//     trust and enrollment generations (checked by verifyPriorWork).
func discardEvidence(installation work.ID, step postgres.ManagedStepEvidence, publicKey [32]byte,
	receipts []postgres.RestartReceipt, history []instanceEvent, routes postgres.DiscardRouteRecord) (retiredInstance, bool) {
	candidate := retiredInstance{Revision: step.Revision, Ordinal: step.RestartOrdinal}
	if !discardTarget(step) || len(receipts) == 0 || routes.Pending || routes.Server == (work.ID{}) {
		return retiredInstance{}, false
	}
	prepared, ok := verifyPreparedWork(installation, step, publicKey, receipts[0])
	if !ok || prepared.Operation != work.ID(step.Lease.Key.OperationID) || !matchesDockerPreparedStep(step, prepared.Step) ||
		!ensuresRevision(prepared, step, step.RestartOrdinal) ||
		!bytes.Equal(prepared.Input.GetEnsureRevision().GetImage().GetDigest(), step.ImageDigest[:]) {
		return retiredInstance{}, false
	}
	if servedBefore(history, prepared.Operation, candidate) {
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

// instanceEvent is one signed start or retirement on the slot. Verified is
// true only for a retirement whose successful completion the node signed.
// Inert is true only for a start that provably never ran: the node signed its
// rejection or a completion with a failure code, or its journal proved it was
// never accepted.
type instanceEvent struct {
	Operation work.ID
	Instance  retiredInstance
	Retire    bool
	Verified  bool
	Inert     bool
	Malformed bool
}

// instanceEvents reads the signer's records of the slot. A node report counts
// only when verified with the keys of the generation that ran the work. The
// worker can store receipts, so an unverified one neither ends an instance
// nor clears a start.
func (s workEvidenceStore) instanceEvents(ctx context.Context, tx *postgres.SigningStepTx, step postgres.ManagedStepEvidence,
	records []postgres.InstanceRecord) ([]instanceEvent, error) {
	events := make([]instanceEvent, 0, len(records))
	for _, record := range records {
		var keys [][ed25519.PublicKeySize]byte
		if len(record.Receipt.Signature) != 0 {
			var err error
			keys, err = tx.CertifiedKeys(ctx, record.Agent, record.Trust, record.Enrollment)
			if err != nil && !errors.Is(err, postgres.ErrNotFound) {
				return nil, err
			}
		}
		events = append(events, instanceEventOf(s.installation, step, keys, record))
	}
	return events, nil
}

// instanceEventOf classifies one signed record with the node keys of its
// generation. A start whose outcome is unknown stays a possible start.
func instanceEventOf(installation work.ID, step postgres.ManagedStepEvidence, keys [][ed25519.PublicKeySize]byte,
	record postgres.InstanceRecord) instanceEvent {
	event := instanceEvent{Operation: record.Operation, Retire: record.Retire}
	input, err := agentwire.DecodeEnvelopeInput(record.Receipt.Input)
	if err != nil {
		return instanceEvent{Operation: record.Operation, Malformed: true}
	}
	var revision string
	if record.Retire {
		revision, event.Instance.Ordinal = input.GetRetireRevision().GetRevisionId(), input.GetRetireRevision().GetRestartOrdinal()
	} else {
		revision, event.Instance.Ordinal = input.GetEnsureRevision().GetRevisionId(), input.GetEnsureRevision().GetRestartOrdinal()
	}
	if event.Instance.Revision, err = work.ParseID(revision); err != nil {
		return instanceEvent{Operation: record.Operation, Malformed: true}
	}
	report, reported := recordTerminal(installation, step, keys, record)
	if record.Retire {
		event.Verified = reported && succeeded(report)
	} else {
		event.Inert = record.Unaccepted || reported && !succeeded(report)
	}
	return event
}

// retirementCompleted verifies a node-signed successful completion of exactly
// the signed retirement record.
func retirementCompleted(installation work.ID, step postgres.ManagedStepEvidence, keys [][ed25519.PublicKeySize]byte,
	record postgres.InstanceRecord) bool {
	report, ok := recordTerminal(installation, step, keys, record)
	return ok && record.Retire && succeeded(report)
}

// recordTerminal verifies the node-signed terminal report of exactly the
// signed record: a completion with or without a failure code, or a rejection.
func recordTerminal(installation work.ID, step postgres.ManagedStepEvidence, keys [][ed25519.PublicKeySize]byte,
	record postgres.InstanceRecord) (*agentwire.Receipt, bool) {
	if len(record.Receipt.Signature) == 0 {
		return nil, false
	}
	report, ok := settledReceipt(receiptScope{Installation: installation, Organization: step.Lease.Key.OrganizationID,
		Project: step.Project, Environment: step.Environment, Resource: step.Resource, Target: step.Target, Agent: record.Agent,
		Role: work.RoleWorkload}, keys, record.Receipt.Input, record.Receipt.SigningBytes, record.Receipt.Signature)
	if !ok || report.OperationId != record.Operation.String() || report.Step != uint32(record.Step) ||
		report.ResourceFence != record.Fence || report.TrustGeneration != record.Trust ||
		report.EnrollmentGeneration != record.Enrollment {
		return nil, false
	}
	return report, true
}

// servedBefore reports whether another operation's signed work may have
// started the candidate with no later verified retirement. Events are oldest
// first and cover every generation, so neither an old enrollment nor a long
// history hides an instance. A record that does not decode counts as a start.
// A start that was rejected, never accepted or completed with a failure code
// is not counted. A start with no verified outcome is.
func servedBefore(history []instanceEvent, operation work.ID, candidate retiredInstance) bool {
	live := false
	for _, event := range history {
		switch {
		case event.Operation == operation:
			// This operation's own work is the candidate S-1 checks.
		case event.Malformed:
			live = true
		case event.Instance != candidate:
		case !event.Retire && event.Inert:
			// The start provably never ran, so it served nothing.
		case !event.Retire:
			live = true
		case event.Verified:
			live = false
		}
	}
	return live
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
