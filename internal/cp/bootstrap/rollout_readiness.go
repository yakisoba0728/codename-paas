package bootstrap

import (
	"crypto/ed25519"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// Nodes report a ready workload every five seconds, so one missed report already breaks the interval.
const (
	readinessMaxGap   = 8 * time.Second
	readinessFresh    = 8 * time.Second
	readinessDeadline = 2 * time.Minute
)

// readyCandidate is the prepared instance a readiness interval belongs to.
type readyCandidate struct {
	Operation, Agent, Resource, Revision work.ID
	Prepared                             work.StepNumber
	WorkDigest, ImageDigest              work.Digest
	Generation                           work.Generation
	RestartOrdinal                       uint64
	ObservationFloor                     uint64
	Connector                            bool
	Session                              work.ID
}

// sustainedReadiness counts the newest run of stored reports that the node key signed for this
// candidate in one session behind one uplink. It returns that uplink and whether the run covers the window.
func sustainedReadiness(reports []postgres.ReadinessReport, key [32]byte, want readyCandidate, window time.Duration, now time.Time) (netip.AddrPort, bool) {
	var uplink netip.AddrPort
	var session work.ID
	var previous uint64
	seen := make([]time.Time, 0, len(reports))
	for _, stored := range reports {
		report, err := agentwire.DecodeWorkloadEvidence(stored.SigningBytes, stored.Signature, ed25519.PublicKey(key[:]))
		if err != nil || !report.Ready || report.Connector != want.Connector ||
			(want.Session != (work.ID{}) && report.Session != want.Session) || report.Operation != want.Operation || report.Agent != want.Agent || report.Resource != want.Resource ||
			report.Revision != want.Revision || report.Step != want.Prepared || report.WorkDigest != want.WorkDigest ||
			report.ImageDigest != want.ImageDigest || report.Generation != want.Generation ||
			report.RestartOrdinal != want.RestartOrdinal || (len(seen) != 0 && (report.Uplink != uplink || report.Session != session)) {
			break
		}
		if want.ObservationFloor != 0 {
			if len(seen) == 0 && report.Sequence < want.ObservationFloor {
				return netip.AddrPort{}, false
			}
			if len(seen) != 0 && report.Sequence >= previous {
				break
			}
			previous = report.Sequence
		}
		uplink, session = report.Uplink, report.Session
		seen = append(seen, report.ObservedAt)
	}
	rule := releases.Readiness{Window: window, MaxGap: readinessMaxGap, Fresh: readinessFresh}
	return uplink, rule.Sustained(seen, now)
}

// candidateUnhealthy reports that the node signed at least one report showing
// this very candidate unready. A readiness deadline that passed on such a
// report is the app's health failure (user_health). Without one the failure
// stays unclassified (E2E-06 ruling R-1).
func candidateUnhealthy(reports []postgres.ReadinessReport, key [32]byte, want readyCandidate) bool {
	for _, stored := range reports {
		report, err := agentwire.DecodeWorkloadEvidence(stored.SigningBytes, stored.Signature, ed25519.PublicKey(key[:]))
		if err == nil && !report.Ready && !report.Connector && report.Operation == want.Operation && report.Agent == want.Agent &&
			report.Resource == want.Resource && report.Revision == want.Revision && report.Step == want.Prepared &&
			report.WorkDigest == want.WorkDigest && report.ImageDigest == want.ImageDigest && report.Generation == want.Generation &&
			report.RestartOrdinal == want.RestartOrdinal {
			return true
		}
	}
	return false
}
