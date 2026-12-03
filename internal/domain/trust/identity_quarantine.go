package trust

import (
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/ports"
)

func ValidIdentityQuarantine(record ports.IdentityQuarantine) bool {
	ref := record.Ref
	return ref.InstallationID != (ports.ID{}) && ref.OrganizationID != (ports.ID{}) &&
		ref.AgentID != (ports.ID{}) && ref.EnrollmentGeneration != 0 && ref.TrustGeneration != 0 &&
		record.Previous.CertificateFingerprint != (ports.Digest{}) && record.Previous.Address.IsValid() &&
		record.New.CertificateFingerprint != (ports.Digest{}) && record.New.Address.IsValid() &&
		!record.DetectedAt.IsZero()
}

func AllowsIdentityQuarantineRelease(record ports.IdentityQuarantine, release ports.IdentityQuarantineRelease, now time.Time) bool {
	return ValidIdentityQuarantine(record) && release.Ref == record.Ref &&
		release.DetectedAt.Equal(record.DetectedAt) && release.OperationID != (ports.OperationID{}) &&
		release.Approver.Valid() && release.Approver.Kind() == model.SubjectHuman &&
		release.ConsumedChallenge != (ports.ChallengeID{}) &&
		!release.ChallengeUsedAt.Before(record.DetectedAt) && !now.Before(release.ChallengeUsedAt)
}
