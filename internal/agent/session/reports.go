package session

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

func signingDigest(m workcodec.Message) ([]byte, error) {
	body, err := workcodec.SigningInput(m)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(body)
	return digest[:], nil
}

func (l *live) reportProof(counter, sequence uint64) *workcodec.ReportProof {
	return &workcodec.ReportProof{SessionId: l.cp.SessionId, AgentId: l.hello.AgentId, KeyId: l.KeyID,
		SessionChallenge: l.cp.SessionChallenge, JournalCounter: counter, ReportSequence: sequence}
}

func (l *live) sendReport(ctx context.Context, m workcodec.Message, p *workcodec.ReportProof) error {
	preimage, err := workcodec.SigningInput(m)
	if err != nil {
		return err
	}
	signature, err := l.Sign(ctx, preimage)
	if err != nil {
		return err
	}
	p.Signature = signature
	if report, ok := m.(*workcodec.Observation); ok && report.KubernetesInventory != nil && !agentwire.InventoryFitsInbox(report) {
		// An oversized snapshot expires the previous observation without interrupting the session.
		return nil
	}
	return l.stream.Send(m)
}

func (l *live) replay(ctx context.Context) error {
	for counter := l.cp.ExpectedJournalCounter + 1; counter <= l.head.Counter; counter++ {
		receipt, err := l.Journal.Receipt(ctx, counter)
		if err != nil {
			return err
		}
		if err := l.publish(ctx, receipt); err != nil {
			return err
		}

	}
	return nil
}

func (l *live) publish(ctx context.Context, receipt *workcodec.Receipt) error {
	report := workcodec.Clone(receipt)
	p := l.reportProof(0, 0)
	workcodec.SetReceiptProof(report, p)
	if err := l.sendReport(ctx, report, p); err != nil {
		return err
	}
	return l.await(ctx, agentwire.ReceiptAnswerWait, "ack-wait", func(m workcodec.Message) (bool, error) {
		ack, ok := m.(*workcodec.ReceiptAck)
		if !ok || ack.CommittedReportSequence != p.ReportSequence {
			return false, nil
		}
		return true, l.ack(ctx, ack)
	})
}

func (l *live) ack(ctx context.Context, ack *workcodec.ReceiptAck) error {
	h := l.hello
	if ack.AgentId != h.AgentId || ack.SessionId != l.cp.SessionId ||
		!bytes.Equal(ack.SessionChallenge, l.cp.SessionChallenge) || ack.TrustGeneration != h.TrustGeneration ||
		ack.EnrollmentGeneration != h.EnrollmentGeneration || ack.CommittedReportSequence == 0 {
		return authorityFailure("ack-scope")
	}
	if err := l.verify(ctx, ack, ack.KeyId, ack.Signature); err != nil {
		return err
	}
	receipt, err := l.Journal.Receipt(ctx, ack.CommittedReportSequence)
	if err != nil {
		return err
	}
	if ack.OperationId != receipt.OperationId || ack.Step != receipt.Step || ack.Sequence != receipt.Sequence ||
		ack.ReceiptPhase != receipt.ReceiptPhase || !bytes.Equal(ack.WorkDigest, receipt.WorkDigest) {
		return authorityFailure("ack-receipt")
	}
	return l.Journal.ConfirmAck(ctx, ack)
}

// await waits up to wait for the CP's answer to a frame the node sent. The
// gateway answers or ends the session within a shorter bound
// (agentwire.ReceiptAnswerBound, agentwire.FrameAnswerBound), so a wait that
// runs out means the CP decided nothing: the session ends as unanswered and
// the node connects again (Transient), never as a refusal.
func (l *live) await(ctx context.Context, wait time.Duration, label unanswered, accept func(workcodec.Message) (bool, error)) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return label
		case m, open := <-l.frames:
			if !open {
				return io.EOF
			}
			done, err := accept(m)
			if done || err != nil {
				return err
			}
			if err := l.deferFrame(ctx, m); err != nil {
				return err
			}
		}
	}
}

func (l *live) deferFrame(ctx context.Context, m workcodec.Message) error {
	switch frame := m.(type) {
	case *workcodec.ProtocolProblem:
		l.writable = false
		l.leaseUntil = time.Time{}
		return ErrDiverged
	case *workcodec.SignedEnvelope, *agentwire.DataStreamGrant:
		if len(l.pending) == 32 {
			return agentwire.ErrFrame
		}
		l.pending = append(l.pending, frame)
		return nil
	case *workcodec.ReceiptAck:
		return l.ack(ctx, frame)
	default:
		return agentwire.ErrFrame
	}
}

func (l *live) observe(ctx context.Context, observation *workcodec.Observation) error {
	if observation == nil {
		return agentwire.ErrFrame
	}
	frame := workcodec.Clone(observation)
	workload := l.hello.GetTargetKind() == workcodec.ServerTarget && slices.Contains(l.hello.GetRoles(), workcodec.WorkloadRole)
	candidate := agentwire.KubernetesInventoryPeer(l.hello) && agentwire.IsConnectorCandidate(frame)
	head, err := l.Journal.Snapshot(ctx)
	if err != nil {
		return err
	}
	resource, change, ok := l.admitServingReport(frame, time.Now(), head.Counter, workload || candidate)
	if !ok {
		return nil
	}
	if (workload || candidate) && !l.adjustObservationTime(frame) {
		return nil
	}
	frame.Sequence = l.sequence.Add(1)
	if frame.KubernetesInventory != nil {
		frame.ObservedGeneration = frame.Sequence
	}
	frame.ReportProof = l.reportProof(head.Counter, frame.Sequence)
	if err := l.sendReport(ctx, frame, frame.ReportProof); err != nil {
		return err
	}
	if candidate {
		l.recordCandidateWatermark(frame)
	} else {
		for _, observed := range frame.GetResources() {
			l.recordObservation(observed.GetResourceId(), frame.Sequence)
		}
	}
	if resource != "" {
		if l.servingReports == nil {
			l.servingReports = make(map[string]servingReport)
		}
		l.servingReports[resource] = change
	}
	return nil
}

func (l *live) recordCandidateWatermark(frame *workcodec.Observation) {
	item := frame.GetResources()[0]
	service, serviceErr := work.ParseID(item.GetResourceId())
	revision, revisionErr := work.ParseID(item.GetRevisionId())
	if serviceErr == nil && revisionErr == nil && service != (work.ID{}) && revision != (work.ID{}) {
		l.recordObservation(work.ConnectorCandidateWatermark(service, revision).String(), frame.Sequence)
	}
}

func (l *live) adjustObservationTime(frame *workcodec.Observation) bool {
	observed := frame.GetObservedAt()
	if observed.CheckValid() != nil {
		return false
	}
	adjusted, safe := l.time.observationTime(observed.AsTime(), time.Now())
	if safe {
		frame.ObservedAt = workcodec.Timestamp(adjusted)
	}
	return safe
}

type servingReport struct {
	digest work.Digest
	at     time.Time
}

// Match gateway admission before advancing the resource watermark.
// The report cadence leaves time for queue and transport jitter.
func (l *live) admitServingReport(frame *workcodec.Observation, now time.Time, counter uint64, readiness bool) (string, servingReport, bool) {
	if agentwire.HasDockerServing(frame) && !slices.Contains(l.cp.Capabilities, workcodec.DockerServingCapability) {
		frame.Resources[0].DockerServingRevisions = nil
		if frame.Resources[0].AppliedOperationId == "" {
			return "", servingReport{}, false
		}
	}
	if readiness || len(frame.GetResources()) != 1 || frame.Resources[0] == nil {
		return "", servingReport{}, true
	}
	item := frame.Resources[0]
	// A peer that did not agree on the field reads the report as one without a verified certificate.
	if !slices.Contains(l.cp.Capabilities, workcodec.RouteServingCertificateCapability) {
		item.ServingCertificate = nil
	}
	if item.RouteTransitionEvidence != nil && !slices.Contains(l.cp.Capabilities, workcodec.EdgeRouteBindingCapability) {
		item.RouteTransitionEvidence = nil
		if item.AppliedOperationId == "" {
			return "", servingReport{}, false
		}
	}
	digest, err := agentwire.ResourceReportCadenceDigest(frame, counter)
	if err != nil {
		return "", servingReport{}, false
	}
	resource := item.GetResourceId()
	previous := l.servingReports[resource]
	wait := agentwire.ResourceObservationMinInterval
	if previous.digest == digest {
		wait = agentwire.ResourceObservationRefresh
	}
	if now.Before(previous.at.Add(wait + time.Second)) {
		return "", servingReport{}, false
	}
	return resource, servingReport{digest: digest, at: now}, true
}

func (l *live) recordObservation(resource string, sequence uint64) {
	id, err := work.ParseID(resource)
	if err != nil || id == (work.ID{}) {
		return
	}
	if l.observations == nil {
		l.observations = make(map[string]uint64)
	}
	resource = id.String()
	if _, seen := l.observations[resource]; !seen && len(l.observations) == workcodec.ObservationWatermarkLimit {
		var oldest string
		for candidate, previous := range l.observations {
			if oldest == "" || previous < l.observations[oldest] || previous == l.observations[oldest] && candidate > oldest {
				oldest = candidate
			}
		}
		delete(l.observations, oldest)
		delete(l.servingReports, oldest)
	}
	l.observations[resource] = sequence
}

func (l *live) observationWatermarks() []*workcodec.ObservationWatermark {
	if len(l.observations) == 0 {
		return nil
	}
	resources := slices.Sorted(maps.Keys(l.observations))
	marks := make([]*workcodec.ObservationWatermark, 0, len(resources))
	for _, resource := range resources {
		marks = append(marks, &workcodec.ObservationWatermark{ResourceId: resource, Sequence: l.observations[resource]})
	}
	return marks
}
