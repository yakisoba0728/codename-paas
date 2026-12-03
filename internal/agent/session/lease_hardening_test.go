package session

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/workcodec"
)

func TestLeaseRejectsEachMismatchedSessionBinding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*workcodec.SessionLease)
	}{
		{"matching lease", nil},
		{"wrong sequence", func(l *workcodec.SessionLease) { l.Sequence++ }},
		{"wrong session", func(l *workcodec.SessionLease) { l.SessionId = reportID }},
		{"wrong agent", func(l *workcodec.SessionLease) { l.AgentId = sessionID }},
		{"wrong trust generation", func(l *workcodec.SessionLease) { l.TrustGeneration++ }},
		{"wrong enrollment generation", func(l *workcodec.SessionLease) { l.EnrollmentGeneration++ }},
		{"wrong policy generation", func(l *workcodec.SessionLease) { l.PolicyGeneration++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _, _, _ := fakeSession()
			now := time.Now()
			cp := &workcodec.HelloResult{AgentId: reportID, SessionId: sessionID, TrustGeneration: 2, EnrollmentGeneration: 3, PolicyGeneration: 4}
			l := live{Session: s, cp: cp, writable: true, time: establish(now, now, now)}
			lease := testLease(cp, &workcodec.Heartbeat{Sequence: 5})
			lease.IssuedAt, lease.ExpiresAt = workcodec.Timestamp(now), workcodec.Timestamp(now.Add(20*time.Second))
			var want error
			if tc.change != nil {
				tc.change(lease)
				want = ErrAuthority
			}
			if err := l.verifyLease(t.Context(), lease, 5, now); !errors.Is(err, want) {
				t.Fatalf("lease verification = %v, want %v", err, want)
			}
		})
	}
}

func TestAuthorityWindowRejectsExpiryAtEitherClockBoundary(t *testing.T) {
	epoch := time.Unix(100, 0)
	anchor := establish(epoch, epoch, epoch)
	for _, tc := range []struct {
		name                           string
		issued, expires, received, now time.Duration
		want                           error
	}{
		{"maximum TTL", 0, time.Minute, 0, time.Second, nil},
		{"over maximum TTL", 0, time.Minute + time.Nanosecond, 0, time.Second, ErrAuthority},
		{"zero TTL", time.Second, time.Second, 0, 0, ErrAuthority},
		{"issued after estimated server time", 2 * time.Second, 4 * time.Second, 0, 0, ErrAuthority},
		{"server expiry equality", 0, time.Second, 0, 0, ErrAuthority},
		{"local expiry equality", 0, 10 * time.Second, -10 * time.Second, 0, ErrAuthority},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := anchor.validWindow(epoch.Add(tc.issued), epoch.Add(tc.expires), epoch.Add(tc.received), epoch.Add(tc.now), time.Minute)
			if !errors.Is(err, tc.want) {
				t.Fatalf("authority window = %v, want %v", err, tc.want)
			}
		})
	}
}
