package trust

import (
	"net/netip"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/ports"
)

func TestIdentityQuarantineReleaseRequiresCurrentHumanApproval(t *testing.T) {
	now := time.Now()
	node := ports.IdentityConnection{CertificateFingerprint: ports.Digest{1}, Address: netip.MustParseAddr("192.0.2.1")}
	record := ports.IdentityQuarantine{
		Ref: ports.IdentityQuarantineRef{InstallationID: ports.ID{1}, OrganizationID: ports.ID{2}, AgentID: ports.ID{3},
			TrustGeneration: 1, EnrollmentGeneration: 1},
		Previous: node, New: node, DetectedAt: now.Add(-time.Minute),
	}
	human, err := model.NewSubject(ports.SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	approved := ports.IdentityQuarantineRelease{
		Ref: record.Ref, DetectedAt: record.DetectedAt, OperationID: ports.OperationID{1}, Approver: human,
		ConsumedChallenge: ports.ChallengeID{1}, ChallengeUsedAt: now.Add(-time.Second),
	}
	if !AllowsIdentityQuarantineRelease(record, approved, now) {
		t.Fatal("current human approval was rejected")
	}
	other := approved
	other.DetectedAt = other.DetectedAt.Add(-time.Second)
	withoutMFA := approved
	withoutMFA.ConsumedChallenge = ports.ChallengeID{}
	for _, rejected := range []ports.IdentityQuarantineRelease{other, withoutMFA, {}} {
		if AllowsIdentityQuarantineRelease(record, rejected, now) {
			t.Fatal("release accepted without a matching human approval")
		}
	}
}
