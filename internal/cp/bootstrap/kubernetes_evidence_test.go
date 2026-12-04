package bootstrap

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

const connectorNamespace = "tenant-a"

var formerConnectorID = restartEvidenceID(0x98)

// connectorLab is the signer's record of one connector resource: signed works
// in fence order, the node reports stored for them, and the certified keys.
type connectorLab struct {
	readiness     []postgres.ReadinessReport
	t             *testing.T
	installation  work.ID
	step          postgres.KubernetesStepEvidence
	private       ed25519.PrivateKey
	formerPrivate ed25519.PrivateKey
	rows          []postgres.ConnectorIntent
	keys          map[connectorSigner][][ed25519.PublicKeySize]byte
	observations  []postgres.SignedObservation
	observedAt    time.Time
	session       work.ID
	floor         uint64
	watermark     uint64
	unread        error
	unsessioned   error
	unreadable    map[connectorSigner]error
	placed        map[work.ID]postgres.PlacedRevision
}

type connectorWork struct {
	operation, revision, expected work.ID
	agent                         work.ID
	step                          uint32
	ordinal                       uint64
	stage                         runtime.KubernetesRevisionStage
	phase                         string
	code                          string
}

// Stored report phases. An unanswered work has none.
const (
	unanswered = ""
	completed  = "Completed"
	rejected   = "Rejected"
)

func newConnectorLab(t *testing.T) *connectorLab {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	lab := &connectorLab{t: t, installation: restartEvidenceID(1), private: private, session: restartEvidenceID(12), watermark: 1,
		keys: map[connectorSigner][][ed25519.PublicKeySize]byte{}}
	lab.step = postgres.KubernetesStepEvidence{Namespace: connectorNamespace, ManagedStepEvidence: postgres.ManagedStepEvidence{
		Project: restartEvidenceID(2), Environment: restartEvidenceID(3), Resource: restartEvidenceID(5), Service: restartEvidenceID(5),
		Application: restartEvidenceID(13), Placement: restartEvidenceID(6), Revision: restartEvidenceID(0x72),
		Target: restartEvidenceID(8), Agent: restartEvidenceID(9), Repository: "registry.example.com/example/app",
		ImageDigest: work.Digest{1}, Port: 8080, Generation: 1, Enrollment: 2, Fence: 100,
		Limits: releases.Limits{DrainTimeout: 4 * time.Second},
		Lease: ports.LeaseFence{Key: ports.StepKey{OrganizationID: restartEvidenceID(10), TrustGeneration: 1,
			OperationID: ports.OperationID(restartEvidenceID(0x20)), Step: 2}},
	}}
	lab.keys[connectorSigner{agent: lab.step.Agent, trust: 1, enrollment: 2}] = [][ed25519.PublicKeySize]byte{[32]byte(public)}
	return lab
}

// add signs one work at the next fence and stores the node report for it.
// A zero phase leaves the work unanswered; a zero agent is the step's.
func (lab *connectorLab) add(w connectorWork) *postgres.ConnectorIntent {
	lab.t.Helper()
	fence := uint64(len(lab.rows) + 1)
	if w.agent == (work.ID{}) {
		w.agent = lab.step.Agent
	}
	key := ports.StepKey{OrganizationID: lab.step.Lease.Key.OrganizationID, OperationID: ports.OperationID(w.operation), Step: work.StepNumber(w.step)}
	source := postgres.KubernetesStep{Project: lab.step.Project, Environment: lab.step.Environment, Service: lab.step.Service,
		Revision: w.revision, Target: lab.step.Target, Agent: w.agent, Namespace: lab.step.Namespace,
		Repository: lab.step.Repository, ImageDigest: lab.step.ImageDigest, Port: 8080, Generation: 1}
	input, digest, err := prepareKubernetesInput(lab.installation, key, source, work.ActionEnsureRevision, w.stage, w.expected, w.ordinal)
	if err != nil {
		lab.t.Fatal(err)
	}
	row := postgres.ConnectorIntent{Operation: w.operation, Agent: w.agent, Step: w.step, Fence: fence, Trust: 1, Enrollment: 2, Input: input}
	if w.phase != unanswered {
		receipt := &agentwire.Receipt{
			OperationId: w.operation.String(), Step: w.step, Sequence: 1, Attempt: 1, LeaseFence: 1, ReceiptPhase: agentwire.Rejected, Code: w.code,
			WorkDigest: digest[:], ResourceGeneration: 1, ResourceFence: fence, AgentId: w.agent.String(), TargetId: lab.step.Target.String(),
			TrustGeneration: 1, EnrollmentGeneration: 2,
			ReportProof: &agentwire.ReportProof{AgentId: w.agent.String(), SessionId: restartEvidenceID(12).String(),
				KeyId: "node-key", JournalCounter: fence, ReportSequence: fence},
		}
		if w.phase == completed {
			receipt.ReceiptPhase, receipt.ObservedGeneration, receipt.ResourceIds = agentwire.Completed, 1, []string{lab.step.Service.String()}
		}
		row.Phase = w.phase
		raw, err := agentwire.SigningInput(receipt)
		if err != nil {
			lab.t.Fatal(err)
		}
		key := lab.private
		if w.agent == formerConnectorID {
			key = lab.formerPrivate
		}
		row.SigningBytes, row.Signature = raw, ed25519.Sign(key, raw)
	}
	lab.rows = append(lab.rows, row)
	return &lab.rows[len(lab.rows)-1]
}

func (lab *connectorLab) shift(operation byte, revision, expected work.ID, phase, code string) *postgres.ConnectorIntent {
	return lab.add(connectorWork{operation: restartEvidenceID(operation), step: 2, stage: runtime.KubernetesShift,
		revision: revision, expected: expected, phase: phase, code: code})
}

// former stores an attempt of a shift the target's former connector identity
// was signed, whose reports the key the signer certified for that identity
// verifies. The ledger binds every attempt of a step to the one agent of its
// step row, so a retry of that shift is another attempt of the former identity.
func (lab *connectorLab) former(revision work.ID, phase string) *postgres.ConnectorIntent {
	lab.t.Helper()
	if lab.formerPrivate == nil {
		public, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			lab.t.Fatal(err)
		}
		lab.formerPrivate = private
		lab.keys[connectorSigner{agent: formerConnectorID, trust: 1, enrollment: 2}] = [][ed25519.PublicKeySize]byte{[32]byte(public)}
	}
	return lab.add(connectorWork{operation: restartEvidenceID(0x11), step: 2, stage: runtime.KubernetesShift, revision: revision,
		phase: phase, agent: formerConnectorID})
}

func (lab *connectorLab) ConnectorIntents(_ context.Context, step postgres.KubernetesStepEvidence, operation ports.ID, before uint64, limit int32) ([]postgres.ConnectorIntent, error) {
	var page []postgres.ConnectorIntent
	for _, row := range slices.Backward(lab.rows) {
		if row.Fence < before && (operation == (ports.ID{}) || row.Operation == operation) && len(page) < int(limit) {
			page = append(page, row)
		}
	}
	return page, nil
}

func (lab *connectorLab) CertifiedKeys(_ context.Context, agent ports.ID, trustGeneration, enrollment uint64) ([][ed25519.PublicKeySize]byte, error) {
	signer := connectorSigner{agent: agent, trust: trustGeneration, enrollment: enrollment}
	return lab.keys[signer], lab.unreadable[signer]
}

func (lab *connectorLab) ReadinessReports(context.Context, work.StepNumber, ports.ID) ([]postgres.ReadinessReport, error) {
	return lab.readiness, nil
}

func (lab *connectorLab) ConnectorObservations(_ context.Context, _ postgres.KubernetesStepEvidence, limit int32) ([]postgres.SignedObservation, error) {
	return lab.observations[:min(len(lab.observations), int(limit))], lab.unread
}

func (lab *connectorLab) ObservationFloor(_ context.Context, step postgres.KubernetesStepEvidence) (ports.ID, uint64, uint64, error) {
	if lab.unsessioned != nil {
		return ports.ID{}, 0, 0, lab.unsessioned
	}
	if step.Agent != lab.step.Agent || step.Service != lab.step.Service || step.Enrollment != lab.step.Enrollment ||
		step.Lease.Key.TrustGeneration != lab.step.Lease.Key.TrustGeneration {
		return ports.ID{}, 0, 0, postgres.ErrNotFound
	}
	return lab.session, lab.floor, lab.watermark, nil
}

// PlacedRevision answers the revisions the API approved for the placement.
func (lab *connectorLab) PlacedRevision(_ context.Context, _ postgres.KubernetesStepEvidence, revision ports.ID) (postgres.PlacedRevision, error) {
	placed, approved := lab.placed[revision]
	if !approved {
		return postgres.PlacedRevision{}, postgres.ErrNotFound
	}
	return placed, nil
}

// observe stores a connector report of the admitted session naming the
// revision a Service selects, signed with key after edit changes it. The
// report is made at observedAt, or now when it is zero.
func (lab *connectorLab) observe(key ed25519.PrivateKey, agent, resource, revision work.ID, edit ...func(*agentwire.Observation)) *postgres.SignedObservation {
	lab.t.Helper()
	sequence := uint64(len(lab.observations) + 1)
	report := agentwire.RuntimeObservation(runtime.ResourceRef{ID: resource, Generation: 1}, runtime.Observation{RevisionID: revision, ObservedAt: lab.observedAt},
		runtime.AppliedResource{})
	challenge := work.SessionChallenge(lab.session)
	report.Sequence, report.ReportProof = sequence, &agentwire.ReportProof{AgentId: agent.String(), SessionId: lab.session.String(),
		KeyId: "node-key", JournalCounter: sequence, ReportSequence: sequence, SessionChallenge: challenge[:]}
	for _, change := range edit {
		change(report)
	}
	raw, err := agentwire.SigningInput(report)
	if err != nil {
		lab.t.Fatal(err)
	}
	lab.observations = append(lab.observations, postgres.SignedObservation{SigningBytes: raw, Signature: ed25519.Sign(key, raw)})
	return &lab.observations[len(lab.observations)-1]
}

func (lab *connectorLab) history() connectorHistory {
	return connectorHistory{ctx: lab.t.Context(), ledger: lab, installation: lab.installation, step: lab.step,
		keys: map[connectorSigner][][ed25519.PublicKeySize]byte{}}
}

func (lab *connectorLab) active() (work.ID, error) { return lab.history().activeRevision() }

// sameHold reports whether err refuses the work as want does: denied, and held
// with want's code or with none.
func sameHold(err, want error) bool {
	return errors.Is(err, want) && errors.Is(err, trust.ErrDenied) &&
		errors.Is(err, errcode.WORK002) == errors.Is(want, errcode.WORK002) && errors.Is(err, errcode.RUN002) == errors.Is(want, errcode.RUN002)
}

// input returns the stage and expected revision the signer would sign now.
func (lab *connectorLab) input() (agentwire.ConnectorRevision, error) {
	lab.t.Helper()
	_, raw, err := lab.history().approvedInput()
	if err != nil {
		return agentwire.ConnectorRevision{}, err
	}
	return agentwire.ReadConnectorRevision(raw)
}

func TestConnectorExpectedRevisionComesFromNodeReports(t *testing.T) {
	first, second, third := restartEvidenceID(0x70), restartEvidenceID(0x71), restartEvidenceID(0x72)
	for _, test := range []struct {
		name  string
		build func(*connectorLab)
		want  work.ID
		err   error
	}{
		{name: "no shift was ever signed", build: func(*connectorLab) {}},
		{name: "last successful shift", want: second, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, completed, "")
			lab.shift(0x12, second, first, completed, "")
		}},
		{name: "a rejected shift leaves the earlier revision", want: first, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, completed, "")
			lab.shift(0x12, second, first, rejected, string(errcode.RUN002))
			lab.shift(0x13, second, first, completed, string(errcode.RUN002))
		}},
		{name: "a shift back is the serving revision", want: first, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, completed, "")
			lab.shift(0x12, second, first, completed, "")
			lab.shift(0x13, first, second, completed, "")
		}},
		{name: "every shift failed", build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, rejected, string(errcode.RUN002))
			lab.shift(0x12, second, work.ID{}, completed, string(errcode.RUN002))
		}},
		{name: "an unanswered shift holds", err: errcode.WORK002, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, completed, "")
			lab.shift(0x12, second, first, unanswered, "")
		}},
		{name: "an unanswered first shift holds", err: errcode.WORK002, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, unanswered, "")
		}},
		{name: "an unanswered shift below failures holds", err: errcode.WORK002, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, unanswered, "")
			lab.shift(0x12, second, work.ID{}, rejected, string(errcode.RUN002))
		}},
		{name: "a retry in flight after a rejection holds", err: errcode.WORK002, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, rejected, string(errcode.RUN002))
			lab.shift(0x11, first, work.ID{}, unanswered, "")
		}},
		{name: "a later attempt answers for a lost report", build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, unanswered, "")
			lab.shift(0x11, first, work.ID{}, rejected, string(errcode.RUN002))
		}},
		{name: "a completed attempt answers for its resend", want: first, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, completed, "")
			lab.shift(0x11, first, work.ID{}, unanswered, "")
		}},
		{name: "an earlier attempt of this step does not hold it", want: first, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, completed, "")
			lab.shift(0x20, third, first, unanswered, "")
		}},
		{name: "a candidate is not a selection", build: func(lab *connectorLab) {
			lab.add(connectorWork{operation: restartEvidenceID(0x11), step: 0, stage: runtime.KubernetesPrepare, revision: first, phase: completed})
		}},
		{name: "a stored report no certified key verifies holds", err: errcode.WORK002, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, completed, "").Enrollment = 1
		}},
		{name: "a stored report of an identity without certified keys holds", err: errcode.WORK002, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, completed, "").Agent = restartEvidenceID(0x99)
		}},
		{name: "a verified report of the former connector names nothing", err: errcode.RUN002, build: func(lab *connectorLab) {
			lab.former(first, completed)
		}},
		{name: "a forged report of the former connector is refused", err: trust.ErrDenied, build: func(lab *connectorLab) {
			lab.former(first, completed).Signature[0] ^= 1
		}},
		{name: "the current key cannot vouch for a former connector's receipt", err: trust.ErrDenied, build: func(lab *connectorLab) {
			row := lab.former(first, completed)
			row.Signature = ed25519.Sign(lab.private, row.SigningBytes)
		}},
		{name: "a report of the former connector stored with another phase is refused", err: trust.ErrDenied, build: func(lab *connectorLab) {
			lab.former(first, completed).Phase = rejected
		}},
		{name: "a retry in flight after the former connector rejected it holds", err: errcode.WORK002, build: func(lab *connectorLab) {
			lab.former(first, rejected)
			lab.former(first, unanswered)
		}},
		{name: "a retry in flight after the former connector completed it holds", err: errcode.WORK002, build: func(lab *connectorLab) {
			lab.former(first, completed)
			lab.former(first, unanswered)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			lab := newConnectorLab(t)
			test.build(lab)
			active, err := lab.active()
			if test.err == nil && (err != nil || active != test.want) {
				t.Fatalf("serving revision = %s, %v; want %s", active, err, test.want)
			}
			if test.err != nil && (!sameHold(err, test.err) || active != (work.ID{})) {
				t.Fatalf("serving revision = %s, %v; want a hold with %s", active, err, test.err)
			}
		})
	}
}

// Without verifiable reports the connector identity's latest signed
// observation names the serving revision: a complete, fresh report of the
// session the signer admitted, of no later generation than the step. Reports
// and holds still win.
func TestConnectorServingRevisionFallsBackToItsSignedObservation(t *testing.T) {
	first, second := restartEvidenceID(0x70), restartEvidenceID(0x71)
	_, stranger, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	replaced := func(lab *connectorLab) { lab.former(first, completed) }
	observed := func(edit ...func(*agentwire.Observation)) func(*connectorLab) {
		return func(lab *connectorLab) {
			replaced(lab)
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, second, edit...)
		}
	}
	earlier := restartEvidenceID(0x13)
	earlierChallenge := work.SessionChallenge(earlier)
	proof := func(sequence, counter uint64) func(*agentwire.Observation) {
		return func(report *agentwire.Observation) {
			report.Sequence, report.ReportProof.ReportSequence, report.ReportProof.JournalCounter = sequence, sequence, counter
		}
	}
	for _, test := range []struct {
		name  string
		build func(*connectorLab)
		want  work.ID
		err   error
	}{
		{name: "the observation decides when reports cannot", want: second, build: observed()},
		{name: "no observation", err: errcode.RUN002, build: replaced},
		{name: "no floor in the most recent heartbeat", err: errcode.RUN002, build: func(lab *connectorLab) {
			lab.watermark = 0
			observed()(lab)
		}},
		{name: "a newer observation is missing from storage", err: errcode.RUN002, build: func(lab *connectorLab) {
			lab.watermark = 3
			observed(proof(2, 2))(lab)
		}},
		{name: "an observation signed by another key", err: errcode.RUN002, build: func(lab *connectorLab) {
			replaced(lab)
			lab.observe(stranger, lab.step.Agent, lab.step.Service, second)
		}},
		{name: "the former key cannot vouch for a current connector's observation", err: errcode.RUN002, build: func(lab *connectorLab) {
			replaced(lab)
			lab.observe(lab.formerPrivate, lab.step.Agent, lab.step.Service, second)
		}},
		{name: "an observation altered after signing", err: errcode.RUN002, build: func(lab *connectorLab) {
			replaced(lab)
			stored := lab.observe(lab.private, lab.step.Agent, lab.step.Service, first)
			stored.SigningBytes = []byte(strings.Replace(string(stored.SigningBytes), first.String(), second.String(), 1))
		}},
		{name: "an observation claimed by another agent", err: errcode.RUN002, build: func(lab *connectorLab) {
			replaced(lab)
			lab.observe(lab.private, restartEvidenceID(0x99), lab.step.Service, second)
		}},
		{name: "an observation of another Service", err: errcode.RUN002, build: func(lab *connectorLab) {
			replaced(lab)
			lab.observe(lab.private, lab.step.Agent, restartEvidenceID(0x55), second)
		}},
		{name: "an observation without a serving revision", err: errcode.RUN002, build: func(lab *connectorLab) {
			replaced(lab)
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, work.ID{})
		}},
		{name: "a stale observation", err: errcode.RUN002, build: func(lab *connectorLab) {
			lab.observedAt = time.Now().Add(-runtime.KubernetesInventoryMaxAge - time.Second)
			observed()(lab)
		}},
		{name: "an observation from the future", err: errcode.RUN002, build: func(lab *connectorLab) {
			lab.observedAt = time.Now().Add(time.Minute)
			observed()(lab)
		}},
		{name: "an observation of an earlier session", err: errcode.RUN002, build: observed(func(report *agentwire.Observation) {
			report.ReportProof.SessionId, report.ReportProof.SessionChallenge = earlier.String(), earlierChallenge[:]
		})},
		{name: "an observation bound to another session's challenge", err: errcode.RUN002, build: observed(func(report *agentwire.Observation) {
			report.ReportProof.SessionChallenge = earlierChallenge[:]
		})},
		{name: "an observation without its journal counter", err: errcode.RUN002, build: observed(func(report *agentwire.Observation) {
			report.ReportProof.JournalCounter = 0
		})},
		{name: "an observation without a resource generation", err: errcode.RUN002, build: observed(func(report *agentwire.Observation) {
			report.ObservedGeneration, report.Resources[0].ResourceGeneration = 0, 0
		})},
		{name: "an observation of a later generation than the step", err: errcode.RUN002, build: observed(func(report *agentwire.Observation) {
			report.ObservedGeneration, report.Resources[0].ResourceGeneration = 2, 2
		})},
		{name: "an identity without an admitted session", err: errcode.RUN002, build: func(lab *connectorLab) {
			observed()(lab)
			lab.unsessioned = postgres.ErrNotFound
		}},
		{name: "more stored reports than the signer reads", err: errcode.RUN002, build: func(lab *connectorLab) {
			replaced(lab)
			for range connectorObservationMax + 1 {
				lab.observe(lab.private, lab.step.Agent, lab.step.Service, second)
			}
		}},
		{name: "the latest signed report decides", want: first, build: func(lab *connectorLab) {
			replaced(lab)
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, second)
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, first)
		}},
		{name: "the latest signed report decides whatever the stored order", want: first, build: func(lab *connectorLab) {
			replaced(lab)
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, second)
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, first)
			slices.Reverse(lab.observations)
		}},
		{name: "a verified report outranks the observation", want: first, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, completed, "")
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, second)
		}},
		{name: "verified failures leave no serving revision", build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, rejected, string(errcode.RUN002))
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, second)
		}},
		{name: "an unanswered shift holds despite the observation", err: errcode.WORK002, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, unanswered, "")
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, second)
		}},
		{name: "an unanswered shift of the former connector holds despite the observation", err: errcode.WORK002, build: func(lab *connectorLab) {
			lab.former(first, unanswered)
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, second)
		}},
		{name: "a retry in flight after the former connector rejected it holds despite the observation", err: errcode.WORK002, build: func(lab *connectorLab) {
			lab.former(first, rejected)
			lab.former(first, unanswered)
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, second)
		}},
		{name: "reports of the latest sequence naming different revisions hold", err: errcode.RUN002, build: func(lab *connectorLab) {
			observed(proof(2, 2))(lab)
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, first, proof(2, 2))
		}},
		{name: "a report of a later journal entry at an earlier sequence holds", err: errcode.RUN002, build: func(lab *connectorLab) {
			observed(proof(1, 3))(lab)
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, first, proof(2, 2))
		}},
		{name: "reports of the latest sequence at different journal entries hold", err: errcode.RUN002, build: func(lab *connectorLab) {
			observed(proof(2, 3))(lab)
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, second, proof(2, 2))
		}},
		{name: "the latest report stored twice decides", want: second, build: func(lab *connectorLab) {
			observed(proof(2, 2))(lab)
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, first, proof(1, 1))
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, second, proof(2, 2))
		}},
		{name: "a stored report no certified key verifies holds despite the observation", err: errcode.WORK002, build: func(lab *connectorLab) {
			lab.shift(0x11, first, work.ID{}, completed, "").Enrollment = 1
			lab.observe(lab.private, lab.step.Agent, lab.step.Service, second)
		}},
		{name: "an observation from before the last acknowledged journal entry", err: errcode.RUN002, build: func(lab *connectorLab) {
			lab.floor = 2
			observed()(lab)
		}},
		{name: "an observation at the last acknowledged journal entry decides", want: second, build: func(lab *connectorLab) {
			lab.floor = 1
			observed()(lab)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			lab := newConnectorLab(t)
			test.build(lab)
			serving, err := lab.history().servingRevision()
			if test.err == nil && (err != nil || serving != test.want) {
				t.Fatalf("serving revision = %s, %v; want %s", serving, err, test.want)
			}
			if test.err != nil && (!sameHold(err, test.err) || serving != (work.ID{})) {
				t.Fatalf("serving revision = %s, %v; want a hold with %s", serving, err, test.err)
			}
		})
	}

	// A ledger that cannot be read holds the work instead of reading as no observation.
	down := errors.New("ledger unavailable")
	for name, fail := range map[string]func(*connectorLab){
		"observation": func(lab *connectorLab) { lab.unread = down },
		"session":     func(lab *connectorLab) { lab.unsessioned = down },
		"keys": func(lab *connectorLab) {
			lab.unreadable = map[connectorSigner]error{{agent: lab.step.Agent, trust: 1, enrollment: lab.step.Enrollment}: down}
		},
	} {
		lab := newConnectorLab(t)
		replaced(lab)
		lab.observe(lab.private, lab.step.Agent, lab.step.Service, second)
		fail(lab)
		if serving, err := lab.history().servingRevision(); !errors.Is(err, down) || errors.Is(err, errcode.RUN002) || serving != (work.ID{}) {
			t.Fatalf("serving revision with unreadable %s: %s, %v", name, serving, err)
		}
	}

	// The signed shift input carries the observed revision as the expected one.
	lab := newConnectorLab(t)
	replaced(lab)
	lab.add(connectorWork{operation: restartEvidenceID(0x20), step: 0, stage: runtime.KubernetesPrepare, revision: lab.step.Revision, phase: completed})
	lab.observe(lab.private, lab.step.Agent, lab.step.Service, second)
	if got, err := lab.input(); err != nil || got.Stage != runtime.KubernetesShift || got.Expected != second {
		t.Fatalf("shift input after the fallback: %+v, %v", got, err)
	}
}

func TestConnectorHistoryRejectsAlteredReports(t *testing.T) {
	first, second := restartEvidenceID(0x70), restartEvidenceID(0x71)
	other := newConnectorLab(t)
	other.step.Service, other.step.Resource = restartEvidenceID(0x55), restartEvidenceID(0x55)
	foreign := other.shift(0x11, first, work.ID{}, completed, "")
	elsewhere := newConnectorLab(t)
	elsewhere.step.Target = restartEvidenceID(0x56)
	offTarget := elsewhere.shift(0x11, first, work.ID{}, completed, "")
	unsigned := newConnectorLab(t).shift(0x11, second, work.ID{}, unanswered, "").Input
	for _, test := range []struct {
		name   string
		phase  string
		code   string
		change func(*connectorLab, *postgres.ConnectorIntent)
	}{
		{"signature", completed, "", func(_ *connectorLab, row *postgres.ConnectorIntent) {
			row.Signature = slices.Clone(row.Signature)
			row.Signature[0] ^= 1
		}},
		{"signature of a failure", rejected, string(errcode.RUN002), func(_ *connectorLab, row *postgres.ConnectorIntent) {
			row.Signature = slices.Clone(row.Signature)
			row.Signature[0] ^= 1
		}},
		{"retained input", completed, "", func(_ *connectorLab, row *postgres.ConnectorIntent) {
			row.Input = unsigned
		}},
		{"retained input of a failure", rejected, string(errcode.RUN002), func(_ *connectorLab, row *postgres.ConnectorIntent) {
			row.Input = unsigned
		}},
		{"stored phase", rejected, string(errcode.RUN002), func(_ *connectorLab, row *postgres.ConnectorIntent) {
			row.Phase = "Completed"
		}},
		{"fence", completed, "", func(lab *connectorLab, row *postgres.ConnectorIntent) {
			row.Fence++
		}},
		{"report of another resource", completed, "", func(_ *connectorLab, row *postgres.ConnectorIntent) {
			row.SigningBytes, row.Signature = foreign.SigningBytes, foreign.Signature
		}},
		{"work of another resource", completed, "", func(_ *connectorLab, row *postgres.ConnectorIntent) {
			*row = *foreign
		}},
		{"report of another target", completed, "", func(_ *connectorLab, row *postgres.ConnectorIntent) {
			row.SigningBytes, row.Signature = offTarget.SigningBytes, offTarget.Signature
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			lab := newConnectorLab(t)
			row := lab.shift(0x11, first, work.ID{}, test.phase, test.code)
			if _, err := lab.active(); err != nil {
				t.Fatalf("unaltered report: %v", err)
			}
			test.change(lab, row)
			active, err := lab.active()
			if !errors.Is(err, trust.ErrDenied) || errors.Is(err, errcode.WORK002) || errors.Is(err, errcode.RUN002) || active != (work.ID{}) {
				t.Fatalf("altered %s was read as evidence: %s, %v", test.name, active, err)
			}
		})
	}
}

func TestConnectorStageFollowsOwnCompletedWork(t *testing.T) {
	first, second := restartEvidenceID(0x70), restartEvidenceID(0x72)
	prepare := connectorWork{operation: restartEvidenceID(0x20), step: 0, stage: runtime.KubernetesPrepare, revision: second, phase: completed}

	lab := newConnectorLab(t)
	lab.shift(0x11, first, work.ID{}, completed, "")
	if got, err := lab.input(); err != nil || got.Stage != runtime.KubernetesPrepare || got.Expected != (work.ID{}) {
		t.Fatalf("before the candidate exists: %+v, %v", got, err)
	}
	refused := prepare
	refused.phase, refused.code = rejected, string(errcode.RUN002)
	lab.add(refused)
	if got, err := lab.input(); err != nil || got.Stage != runtime.KubernetesPrepare {
		t.Fatalf("after a rejected candidate: %+v, %v", got, err)
	}
	lab.add(prepare)
	if got, err := lab.input(); err != nil || got.Stage != runtime.KubernetesShift || got.Revision != second || got.Expected != first {
		t.Fatalf("after the candidate completed: %+v, %v", got, err)
	}

	// The worker's proposal for the same step must equal what the signer derives.
	_, approved, err := lab.history().approvedInput()
	if err != nil {
		t.Fatal(err)
	}
	source := postgres.KubernetesStep{Project: lab.step.Project, Environment: lab.step.Environment, Service: lab.step.Service,
		Revision: second, Target: lab.step.Target, Agent: lab.step.Agent, Namespace: lab.step.Namespace,
		Repository: lab.step.Repository, ImageDigest: lab.step.ImageDigest, Port: 8080, Generation: 1}
	for _, proposal := range []struct {
		claimed work.ID
		same    bool
	}{{first, true}, {work.ID{}, false}, {restartEvidenceID(0x7f), false}} {
		raw, _, err := prepareKubernetesInput(lab.installation, lab.step.Lease.Key, source, work.ActionEnsureRevision, runtime.KubernetesShift, proposal.claimed, 0)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Equal(raw, approved) != proposal.same {
			t.Fatalf("a proposal expecting %s matched the signer's input: %t", proposal.claimed, !proposal.same)
		}
	}

	// A candidate another operation prepared does not advance this one.
	foreign := newConnectorLab(t)
	foreign.shift(0x11, first, work.ID{}, completed, "")
	borrowed := prepare
	borrowed.operation = restartEvidenceID(0x21)
	foreign.add(borrowed)
	if got, err := foreign.input(); err != nil || got.Stage != runtime.KubernetesPrepare {
		t.Fatalf("another operation's candidate: %+v, %v", got, err)
	}
}

// The signer takes the node labels a placement requires from the revision the
// API approved and signs them into every revision stage. A proposal that drops
// or alters one is not the input it signs.
func TestConnectorSignsTheApprovedNodeLabels(t *testing.T) {
	labels := []runtime.KubernetesNodeLabel{{Key: "example.test/zone", Value: "edge"}, {Key: "kubernetes.io/os", Value: "linux"}}
	altered := slices.Clone(labels)
	altered[0].Value = "core"
	for name, approve := range map[string]func(*connectorLab){
		"candidate": func(*connectorLab) {},
		"shift": func(lab *connectorLab) {
			lab.add(connectorWork{operation: work.ID(lab.step.Lease.Key.OperationID), stage: runtime.KubernetesPrepare,
				revision: lab.step.Revision, phase: completed})
		},
		"restart": func(lab *connectorLab) {
			lab.step.RestartOrdinal, lab.step.PreviousOrdinal = 2, 1
			lab.shift(0x11, lab.step.Revision, work.ID{}, completed, "")
			lab.add(connectorWork{operation: restartEvidenceID(0x12), stage: runtime.KubernetesRestart,
				revision: lab.step.Revision, expected: lab.step.Revision, ordinal: 1, phase: completed})
		},
	} {
		t.Run(name, func(t *testing.T) {
			lab := newConnectorLab(t)
			lab.step.RequiredNodeLabels = labels
			approve(lab)
			_, approved, err := lab.history().approvedInput()
			if err != nil {
				t.Fatal(err)
			}
			if signed := signedNodeLabels(t, approved); !slices.Equal(signed, labels) {
				t.Fatalf("signed node labels = %+v, want %+v", signed, labels)
			}
			for kind, proposed := range map[string][]runtime.KubernetesNodeLabel{
				"approved": labels, "none": nil, "one dropped": labels[1:], "altered": altered,
			} {
				if slices.Equal(lab.proposal(approved, proposed), approved) != (kind == "approved") {
					t.Fatalf("the %s labels matched the signer's input: %t", kind, kind != "approved")
				}
			}
		})
	}
}

// signedNodeLabels reads the node labels a signed revision input carries.
func signedNodeLabels(t *testing.T, raw []byte) []runtime.KubernetesNodeLabel {
	t.Helper()
	message, err := agentwire.DecodeEnvelopeInput(raw)
	if err != nil {
		t.Fatal(err)
	}
	var labels []runtime.KubernetesNodeLabel
	for _, label := range message.GetEnsureRevision().GetSettings().GetRequiredNodeLabels() {
		labels = append(labels, runtime.KubernetesNodeLabel{Key: label.GetKey(), Value: label.GetValue()})
	}
	return labels
}

// proposal is the worker's input for the stage of the approved one, made
// with the given node labels.
func (lab *connectorLab) proposal(approved []byte, labels []runtime.KubernetesNodeLabel) []byte {
	lab.t.Helper()
	revision, err := agentwire.ReadConnectorRevision(approved)
	if err != nil {
		lab.t.Fatal(err)
	}
	source := postgres.KubernetesStep{Project: lab.step.Project, Environment: lab.step.Environment, Service: lab.step.Service,
		Revision: lab.step.Revision, Target: lab.step.Target, Agent: lab.step.Agent, Namespace: lab.step.Namespace,
		Repository: lab.step.Repository, ImageDigest: lab.step.ImageDigest, Port: 8080, Generation: 1, RequiredNodeLabels: labels}
	raw, _, err := prepareKubernetesInput(lab.installation, lab.step.Lease.Key, source, work.ActionEnsureRevision,
		revision.Stage, revision.Expected, revision.Ordinal)
	if err != nil {
		lab.t.Fatal(err)
	}
	return raw
}

func TestConnectorRetirementNeedsOwnShift(t *testing.T) {
	first, second := restartEvidenceID(0x70), restartEvidenceID(0x72)
	operation := restartEvidenceID(0x20)
	build := func(t *testing.T, works ...connectorWork) *connectorLab {
		lab := newConnectorLab(t)
		lab.step.Retire = true
		lab.step.Lease.Key.Step = 5
		for _, w := range works {
			lab.add(w)
		}
		return lab
	}
	bound := connectorWork{operation: restartEvidenceID(0x11), step: 2, stage: runtime.KubernetesShift, revision: first, phase: completed}
	prepared := connectorWork{operation: operation, step: 0, stage: runtime.KubernetesPrepare, revision: second, phase: completed}
	shifted := connectorWork{operation: operation, step: 2, stage: runtime.KubernetesShift, revision: second, expected: first, phase: completed}
	verified := connectorWork{operation: operation, step: 3, stage: runtime.KubernetesShift, revision: second, expected: second, phase: completed}

	lab := build(t, bound, prepared, shifted, verified)
	input, raw, err := lab.history().approvedInput()
	if err != nil || input.Action != work.ActionRetireRevision {
		t.Fatalf("retirement after the shift: %+v, %v", input, err)
	}
	if want, _, _ := agentwire.PrepareKubernetesRetirement(lab.step.Service, first, connectorNamespace, 4*time.Second); !slices.Equal(want.Digest[:], input.Digest[:]) || len(raw) == 0 {
		t.Fatal("the retirement does not name the revision the shift replaced")
	}

	// After a failed check only the selector's return to the replaced revision
	// lets the approved one retire.
	unchecked := verified
	unchecked.phase, unchecked.code = rejected, string(errcode.RUN002)
	restored := connectorWork{operation: operation, step: 4, stage: runtime.KubernetesShift, revision: first, expected: second, phase: completed}
	input, _, err = build(t, bound, prepared, shifted, unchecked, restored).history().approvedInput()
	want, _, _ := agentwire.PrepareKubernetesRetirement(lab.step.Service, second, connectorNamespace, 4*time.Second)
	if err != nil || input.Digest != want.Digest {
		t.Fatalf("retirement after the selector went back: %+v, %v", input, err)
	}

	failed := shifted
	failed.phase, failed.code = rejected, string(errcode.RUN002)
	firstBinding := shifted
	firstBinding.expected = work.ID{}
	unrestored := restored
	unrestored.phase, unrestored.code = rejected, string(errcode.RUN002)
	for name, works := range map[string][]connectorWork{
		"no shift by this operation": {bound, prepared},
		"the shift failed":           {bound, prepared, failed},
		"no serving verification":    {bound, prepared, shifted},
		"nothing was replaced":       {prepared, firstBinding},
		"the selector moved on": {bound, prepared, shifted,
			{operation: restartEvidenceID(0x30), step: 2, stage: runtime.KubernetesShift, revision: first, expected: second, phase: completed}},
		"a failed check before the selector went back": {bound, prepared, shifted, unchecked},
		"another operation returned the selector": {bound, prepared, shifted, unchecked,
			{operation: restartEvidenceID(0x30), step: 2, stage: runtime.KubernetesShift, revision: first, expected: second, phase: completed}},
		"a failed return of the selector":                 {bound, prepared, shifted, unchecked, unrestored},
		"a return of the selector without a failed check": {bound, prepared, shifted, verified, restored},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := build(t, works...).history().approvedInput(); !errors.Is(err, trust.ErrDenied) {
				t.Fatalf("retirement was approved: %v", err)
			}
		})
	}
}

// A failed check of this operation's shift returns the selector to the
// revision the shift replaced, described as the API approved that revision,
// while the selector still holds the approved one. An unsettled or unproved
// history signs no return.
func TestConnectorRestorationReturnsToTheReplacedRevision(t *testing.T) {
	first, second := restartEvidenceID(0x70), restartEvidenceID(0x72)
	operation := restartEvidenceID(0x20)
	previous := postgres.PlacedRevision{ID: first, Repository: "registry.example.com/example/previous", ImageDigest: work.Digest{2},
		Port: 8081, RequiredNodeLabels: []runtime.KubernetesNodeLabel{{Key: "example.test/zone", Value: "edge"}}}
	build := func(t *testing.T, works ...connectorWork) *connectorLab {
		lab := newConnectorLab(t)
		lab.step.Lease.Key.Step = 4
		lab.placed = map[work.ID]postgres.PlacedRevision{first: previous}
		for _, w := range works {
			lab.add(w)
		}
		return lab
	}
	bound := connectorWork{operation: restartEvidenceID(0x11), step: 2, stage: runtime.KubernetesShift, revision: first, phase: completed}
	prepared := connectorWork{operation: operation, step: 0, stage: runtime.KubernetesPrepare, revision: second, phase: completed}
	shifted := connectorWork{operation: operation, step: 2, stage: runtime.KubernetesShift, revision: second, expected: first, phase: completed}
	unchecked := connectorWork{operation: operation, step: 3, stage: runtime.KubernetesShift, revision: second, expected: second,
		phase: rejected, code: string(errcode.RUN002)}

	lab := build(t, bound, prepared, shifted, unchecked)
	_, approved, err := lab.history().approvedInput()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := agentwire.ReadConnectorRevision(approved); err != nil || got.Stage != runtime.KubernetesShift ||
		got.Revision != first || got.Expected != second {
		t.Fatalf("return of the selector = %+v, %v", got, err)
	}
	if signed := signedNodeLabels(t, approved); !slices.Equal(signed, previous.RequiredNodeLabels) {
		t.Fatalf("the return signed the node labels %+v", signed)
	}
	// The worker proposes the same input from the revision it returns to, and
	// only from that one.
	source := postgres.KubernetesStep{Project: lab.step.Project, Environment: lab.step.Environment, Service: lab.step.Service,
		Revision: first, Target: lab.step.Target, Agent: lab.step.Agent, Namespace: lab.step.Namespace,
		Repository: previous.Repository, ImageDigest: previous.ImageDigest, Port: previous.Port, Generation: 1,
		RequiredNodeLabels: previous.RequiredNodeLabels}
	approvedSource := source
	approvedSource.Repository, approvedSource.ImageDigest, approvedSource.Port, approvedSource.RequiredNodeLabels =
		lab.step.Repository, lab.step.ImageDigest, 8080, nil
	for name, proposal := range map[string]postgres.KubernetesStep{"returned": source, "described as the approved": approvedSource} {
		raw, _, err := prepareKubernetesInput(lab.installation, lab.step.Lease.Key, proposal, work.ActionEnsureRevision,
			runtime.KubernetesShift, second, 0)
		if err != nil || slices.Equal(raw, approved) != (name == "returned") {
			t.Fatalf("the %s revision proposed the signer's input: %t, %v", name, name != "returned", err)
		}
	}

	checked := unchecked
	checked.phase, checked.code = completed, ""
	if got, err := build(t, bound, prepared, shifted, checked).input(); err != nil || got.Revision != second || got.Expected != second {
		t.Fatalf("after a check that succeeded: %+v, %v", got, err)
	}
	retry := build(t, bound, prepared, shifted, unchecked)
	retry.step.Lease.Key.Step = work.StepNumber(unchecked.step)
	if got, err := retry.input(); err != nil || got.Revision != second || got.Expected != second {
		t.Fatalf("a retry of the refused check: %+v, %v", got, err)
	}
	open := unchecked
	open.phase, open.code = unanswered, ""
	unshifted := shifted
	unshifted.phase = unanswered
	firstBinding := shifted
	firstBinding.expected = work.ID{}
	moved := connectorWork{operation: restartEvidenceID(0x30), step: 2, stage: runtime.KubernetesShift,
		revision: restartEvidenceID(0x74), expected: second, phase: completed}
	returned := connectorWork{operation: operation, step: 4, stage: runtime.KubernetesShift, revision: first, expected: second, phase: completed}
	unplaced := bound
	unplaced.revision = restartEvidenceID(0x76)
	fromUnplaced := shifted
	fromUnplaced.expected = unplaced.revision
	for name, test := range map[string]struct {
		works []connectorWork
		step  work.StepNumber
		want  error
	}{
		"an unanswered check":               {works: []connectorWork{bound, prepared, shifted, open}, want: errSelectionPending},
		"an unanswered shift":               {works: []connectorWork{bound, prepared, unshifted, unchecked}, want: errSelectionPending},
		"no shift by this operation":        {works: []connectorWork{bound, prepared, unchecked}, want: trust.ErrDenied},
		"a first binding":                   {works: []connectorWork{prepared, firstBinding, unchecked}, want: trust.ErrDenied},
		"a revision the API never approved": {works: []connectorWork{unplaced, prepared, fromUnplaced, unchecked}, want: trust.ErrDenied},
		"the selector moved on":             {works: []connectorWork{bound, prepared, shifted, unchecked, moved}, want: trust.ErrDenied},
		"the selector already went back": {works: []connectorWork{bound, prepared, shifted, unchecked, returned}, step: 5,
			want: trust.ErrDenied},
	} {
		t.Run(name, func(t *testing.T) {
			lab := build(t, test.works...)
			lab.step.Lease.Key.Step = cmp.Or(test.step, lab.step.Lease.Key.Step)
			if _, err := lab.input(); !errors.Is(err, test.want) {
				t.Fatalf("return of the selector = %v, want %v", err, test.want)
			}
		})
	}
}

func TestConnectorRestartRequiresSignedServingRevisionAndOrdinal(t *testing.T) {
	newLab := func(t *testing.T) *connectorLab {
		lab := newConnectorLab(t)
		lab.step.RestartOrdinal, lab.step.PreviousOrdinal = 2, 1
		lab.shift(0x11, lab.step.Revision, work.ID{}, completed, "")
		lab.add(connectorWork{operation: restartEvidenceID(0x12), stage: runtime.KubernetesRestart,
			revision: lab.step.Revision, expected: lab.step.Revision, ordinal: 1, phase: completed})
		return lab
	}
	t.Run("issued ordinal survives a selector recheck", func(t *testing.T) {
		lab := newLab(t)
		lab.shift(0x13, lab.step.Revision, lab.step.Revision, completed, "")
		got, err := lab.input()
		if err != nil || got.Stage != runtime.KubernetesRestart || got.Ordinal != 2 || got.Expected != lab.step.Revision {
			t.Fatalf("approved restart = %+v, %v", got, err)
		}
	})
	t.Run("unsettled shift", func(t *testing.T) {
		lab := newLab(t)
		lab.shift(0x13, restartEvidenceID(0x44), lab.step.Revision, unanswered, "")
		if _, err := lab.input(); !errors.Is(err, errSelectionPending) {
			t.Fatalf("restart allowed with unsettled shift: %v", err)
		}
	})
	t.Run("changed prior ordinal", func(t *testing.T) {
		lab := newLab(t)
		lab.step.PreviousOrdinal = 0
		if _, err := lab.input(); !errors.Is(err, trust.ErrDenied) {
			t.Fatalf("restart allowed with an unproved ordinal: %v", err)
		}
	})
	t.Run("restore after the approved restart fails", func(t *testing.T) {
		lab := newLab(t)
		lab.add(connectorWork{operation: work.ID(lab.step.Lease.Key.OperationID), step: 1,
			stage: runtime.KubernetesRestart, revision: lab.step.Revision, expected: lab.step.Revision, ordinal: 2,
			phase: rejected, code: string(errcode.RUN002)})
		got, err := lab.input()
		if err != nil || got.Stage != runtime.KubernetesRestart || got.Ordinal != 1 || got.Expected != lab.step.Revision {
			t.Fatalf("approved restart restoration = %+v, %v", got, err)
		}
	})
	t.Run("completed restoration consumes the approved restart", func(t *testing.T) {
		lab := newLab(t)
		operation := work.ID(lab.step.Lease.Key.OperationID)
		lab.add(connectorWork{operation: operation, step: 1,
			stage: runtime.KubernetesRestart, revision: lab.step.Revision, expected: lab.step.Revision, ordinal: 2,
			phase: rejected, code: string(errcode.RUN002)})
		lab.add(connectorWork{operation: operation, step: 2,
			stage: runtime.KubernetesRestart, revision: lab.step.Revision, expected: lab.step.Revision, ordinal: 1,
			phase: completed})
		key := &lab.step.Lease.Key
		key.Step = 3
		if _, err := lab.input(); !errors.Is(err, trust.ErrDenied) {
			t.Fatalf("a restored restart was approved again: %v", err)
		}
	})
}
