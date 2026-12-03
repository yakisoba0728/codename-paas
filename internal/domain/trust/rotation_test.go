package trust

import (
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestRotationApprovalBindsFreshHumanStepUp(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	slot := work.ID{1}
	node := Identity{
		Target:  Target{InstallationID: work.ID{2}, OrganizationID: work.ID{3}, TargetID: work.ID{4}, Kind: Server},
		AgentID: work.ID{5}, EnrollmentGeneration: 6, TrustGeneration: 7, SealingKeyID: work.Digest{8},
		Current: Certificate{Fingerprint: work.Digest{9}},
	}
	human, err := model.NewSubject(ports.SubjectID{10}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	approval := RotationApproval{
		Writer: API, SlotID: slot, Approver: human, KeyID: work.Digest{11},
		MFA: ports.StepUpReceipt{ChallengeID: ports.ChallengeID{12}, ConsumedAt: now}, ExpiresAt: now.Add(time.Minute),
	}
	approval.Intent = RotationIntent(slot, node, approval.KeyID)
	rule, ok := policy.Lookup(approval.Intent.Action)
	if !ok || rule.Permission != "human-fresh-mfa" || rule.Risk != model.RiskSensitive {
		t.Fatal("rotation must use the single-approval step-up policy")
	}
	if !approval.Allows(slot, node, now) {
		t.Fatal("approved rotation denied")
	}
	for _, change := range []func(*Identity){
		func(n *Identity) { n.OrganizationID[0]++ },
		func(n *Identity) { n.TargetID[0]++ },
		func(n *Identity) { n.EnrollmentGeneration++ },
		func(n *Identity) { n.TrustGeneration++ },
		func(n *Identity) { n.Current.Fingerprint[0]++ },
		func(n *Identity) { n.SealingKeyID[0]++ },
	} {
		other := node
		change(&other)
		if approval.Allows(slot, other, now) {
			t.Fatal("approval was accepted for a different rotation")
		}
	}
	approval.ExpiresAt = now.Add(rotationApprovalLifetime + time.Second)
	if approval.Allows(slot, node, now) {
		t.Fatal("approval exceeds the step-up lifetime")
	}
}
