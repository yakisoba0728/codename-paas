package trust

import (
	"crypto/sha256"
	"encoding/binary"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const rotationApprovalLifetime = 90 * time.Second

// RotationApproval is the projection of an approved slot and its consumed step-up proof.
type RotationApproval struct {
	Writer    Writer
	SlotID    work.ID
	Approver  ports.Principal
	Intent    ports.ActionIntent
	MFA       ports.StepUpReceipt
	KeyID     work.Digest
	ExpiresAt time.Time
	Consumed  bool
	Revoked   bool
}

// RotationIntent binds the R1-B single-approval action to one seal transition.
func RotationIntent(slot work.ID, node Identity, key work.Digest) ports.ActionIntent {
	body := append([]byte("codename/seal-rotation-approval/v1\x00"), slot[:]...)
	body = append(body, node.TargetID[:]...)
	body = append(body, node.AgentID[:]...)
	body = binary.BigEndian.AppendUint64(body, uint64(node.EnrollmentGeneration))
	body = binary.BigEndian.AppendUint64(body, uint64(node.TrustGeneration))
	body = append(body, node.Current.Fingerprint[:]...)
	body = append(body, node.SealingKeyID[:]...)
	body = append(body, key[:]...)
	return ports.ActionIntent{
		Action: "approveApproval",
		Resource: ports.ScopedResource{
			Scope:    model.ScopeRef{InstallationID: node.InstallationID, OrganizationID: node.OrganizationID},
			Resource: work.ResourceRef{ID: slot},
		},
		Digest: sha256.Sum256(body),
	}
}

func (a RotationApproval) Allows(slot work.ID, node Identity, now time.Time) bool {
	return a.Writer == API && !a.Consumed && !a.Revoked &&
		slot != (work.ID{}) && a.SlotID == slot &&
		a.Approver.Valid() && a.Approver.Kind() == model.SubjectHuman &&
		a.MFA.ChallengeID != (ports.ChallengeID{}) && !a.MFA.ConsumedAt.IsZero() &&
		!now.Before(a.MFA.ConsumedAt) && now.Before(a.ExpiresAt) &&
		!a.ExpiresAt.After(a.MFA.ConsumedAt.Add(rotationApprovalLifetime)) &&
		a.KeyID != (work.Digest{}) && a.KeyID != node.SealingKeyID &&
		a.Intent == RotationIntent(slot, node, a.KeyID)
}

// ReturnApprovalDigest binds the MFA-approved request to the expired identity and CSR.
func ReturnApprovalDigest(slot work.ID, node Identity, key, csr work.Digest) work.Digest {
	intent := RotationIntent(slot, node, key)
	body := append([]byte("codename/return-approval/v1\x00"), intent.Digest[:]...)
	return sha256.Sum256(append(body, csr[:]...))
}
