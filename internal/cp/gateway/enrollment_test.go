package gateway

import (
	"net/netip"
	"testing"
	"time"
)

func TestEnrollmentAddressPrefixes(t *testing.T) {
	for remote, want := range map[string]string{
		"[2001:db8:1:2:3::1]:7444":   "2001:db8:1:2::",
		"[2001:db8:1:2:4::1%eth0]:1": "2001:db8:1:2::",
		"[2001:db8:1:3::1]:1":        "2001:db8:1:3::",
		"[::ffff:192.0.2.100]:7444":  "192.0.2.100",
		"192.0.2.101:7444":           "192.0.2.101",
	} {
		if got := enrollmentAddress(remote); got.String() != want {
			t.Errorf("%s: got %s, want %s", remote, got, want)
		}
	}
}

func TestEnrollmentLimitsSampleDenials(t *testing.T) {
	now := time.Now()
	var limit attempts
	first := enrollmentAddress("[2001:db8:1:2::1]:7444")
	second := enrollmentAddress("[2001:db8:1:2::2]:7444")
	for range enrollmentAttemptsPerPrefix {
		checkEnrollmentAdmission(t, &limit, first, now, true, true)
	}
	checkEnrollmentAdmission(t, &limit, second, now, false, true)
	checkEnrollmentAdmission(t, &limit, first, now, false, false)
	checkEnrollmentAdmission(t, &limit, second, now, false, false)
	checkEnrollmentAdmission(t, &limit, second, now.Add(time.Minute), true, true)
}

func TestEnrollmentLimitsSamplePrefixOverflow(t *testing.T) {
	now := time.Now()
	var limit attempts
	prefix := func(i int) netip.Addr {
		return netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i & 255)})
	}
	for i := range enrollmentPrefixesPerWindow {
		checkEnrollmentAdmission(t, &limit, prefix(i), now, true, true)
	}
	checkEnrollmentAdmission(t, &limit, prefix(enrollmentPrefixesPerWindow), now, false, true)
	checkEnrollmentAdmission(t, &limit, prefix(enrollmentPrefixesPerWindow+1), now, false, false)
	checkEnrollmentAdmission(t, &limit, prefix(0), now, true, true)
	checkEnrollmentAdmission(t, &limit, prefix(enrollmentPrefixesPerWindow), now.Add(time.Minute), true, true)
}

func checkEnrollmentAdmission(t *testing.T, limit *attempts, ip netip.Addr, now time.Time, wantAdmitted, wantAudit bool) {
	t.Helper()
	admitted, audit := limit.admit(ip, now)
	if admitted != wantAdmitted || audit != wantAudit {
		t.Fatalf("%s: got admitted=%t audit=%t, want admitted=%t audit=%t", ip, admitted, audit, wantAdmitted, wantAudit)
	}
}
