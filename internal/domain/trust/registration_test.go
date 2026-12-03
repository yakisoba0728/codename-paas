package trust

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
)

func TestEnrollmentApprovalDigestBindsEveryInput(t *testing.T) {
	enrollment, org, csr, incident := work.ID{1}, work.ID{2}, work.Digest{3}, work.ID{4}
	approved := EnrollmentApprovalDigest(enrollment, org, csr, incident)
	for name, other := range map[string]work.Digest{
		"another enrollment":   EnrollmentApprovalDigest(work.ID{9}, org, csr, incident),
		"another organization": EnrollmentApprovalDigest(enrollment, work.ID{9}, csr, incident),
		"another CSR":          EnrollmentApprovalDigest(enrollment, org, work.Digest{9}, incident),
		"another incident":     EnrollmentApprovalDigest(enrollment, org, csr, work.ID{9}),
		"no incident":          EnrollmentApprovalDigest(enrollment, org, csr, work.ID{}),
		"swapped identifiers":  EnrollmentApprovalDigest(org, enrollment, csr, incident),
	} {
		if other == approved {
			t.Errorf("%s produced the approved intent", name)
		}
	}
	// Clients outside Go compute the same bytes: the operation name and version, then the fixed-size inputs in order.
	body := append([]byte("codename/approveEnrollment/v1\x00"), enrollment[:]...)
	body = append(append(append(body, org[:]...), csr[:]...), incident[:]...)
	if want := sha256.Sum256(body); approved != want {
		t.Fatalf("approval intent %s, want %s", hex.EncodeToString(approved[:]), hex.EncodeToString(want[:]))
	}
}
