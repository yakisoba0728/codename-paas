package session

import (
	"context"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

// Renewal delegates CSR creation and certificate installation to the node identity owner.
// Install must verify the returned certificate against the requested key before opening its successor session.
type Renewal struct {
	Request *workcodec.CertificateRenewal
	Install func(context.Context, *workcodec.CertificateResult) error
}

func (l *live) renewCertificate(ctx context.Context, request Renewal) error {
	h := l.hello
	if request.Request == nil || request.Install == nil ||
		request.Request.EnrollmentGeneration != h.EnrollmentGeneration ||
		request.Request.TrustGeneration != h.TrustGeneration {
		return authorityFailure("renewal-request")
	}
	head, err := l.Journal.Snapshot(ctx)
	if err != nil {
		return err
	}
	frame := workcodec.Clone(request.Request)
	frame.ReportProof = l.reportProof(head.Counter, l.sequence.Add(1))
	if err := l.sendReport(ctx, frame, frame.ReportProof); err != nil {
		return err
	}
	return l.await(ctx, agentwire.FrameAnswerWait, "renewal-wait", func(frame workcodec.Message) (bool, error) {
		result, ok := frame.(*workcodec.CertificateResult)
		if !ok {
			return false, nil
		}
		if len(result.CertificateChainDer) == 0 || result.ExpiresAt.CheckValid() != nil ||
			result.EnrollmentGeneration != h.EnrollmentGeneration || result.TrustGeneration != h.TrustGeneration {
			return true, authorityFailure("renewal-result")
		}
		return true, request.Install(ctx, result)
	})
}
