package gateway

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type resourceObservationInbox struct {
	resources []work.ID
	other     int
	err       error
}

func (i *resourceObservationInbox) Insert(_ context.Context, _ Scope, frame []byte) error {
	payload, ok := agentwire.ReadResourceObservationFrame(frame)
	report := new(agentwire.Observation)
	if !ok || agentwire.Decode(payload, report) != nil {
		i.other++
		return i.err
	}
	seen, err := agentwire.ParseResourceObservation(report, report.ObservedAt.AsTime())
	if err != nil {
		return err
	}
	i.resources = append(i.resources, seen.Resource)
	return i.err
}

type observationRelay struct {
	Relay
	observed int
}

func (r *observationRelay) Observe(context.Context, Scope, *agentwire.Observation) error {
	r.observed++
	return agentwire.Denied()
}

func newConnectorFixture(t *testing.T) inventoryFixture {
	t.Helper()
	f := newInventoryFixture(t)
	f.session.mode, f.session.resources = agentwire.Normal, new(resourceReports)
	return f
}

func (f inventoryFixture) resourceObservation(t *testing.T, resource, revision work.ID, at time.Time, sequence uint64) *agentwire.Observation {
	t.Helper()
	ref := runtime.ResourceRef{ID: resource, Generation: 1}
	report := agentwire.RuntimeObservation(ref, runtime.Observation{Ready: true, RevisionID: revision, ObservedAt: at},
		runtime.AppliedResource{Generation: 1, RevisionID: revision, OperationID: work.ID{9}, Step: 1})
	report.Sequence = sequence
	report.ReportProof = &agentwire.ReportProof{SessionId: f.session.checkpoint.SessionId, AgentId: f.session.hello.AgentId,
		KeyId: "node", JournalCounter: 1, ReportSequence: sequence, SessionChallenge: make([]byte, 32)}
	f.signObservation(t, report)
	return report
}

func (f inventoryFixture) signObservation(t *testing.T, report *agentwire.Observation) {
	t.Helper()
	input, err := agentwire.SigningInput(report)
	if err != nil {
		t.Fatal(err)
	}
	report.ReportProof.Signature = ed25519.Sign(f.key, input)
}

func TestGatewayKeepsConnectorSessionAfterResourceObservation(t *testing.T) {
	f := newConnectorFixture(t)
	now := time.Now()
	inventory := f.report(now, []runtime.KubernetesNode{{Name: "node", Ready: true}})
	inventory.Sequence, inventory.ObservedGeneration, inventory.ReportProof.ReportSequence = 2, 2, 2
	if err := signInventoryFixture(inventory, f.key); err != nil {
		t.Fatal(err)
	}
	f.stream.AgentReceiver = &inventoryReceiver{reports: []*agentwire.Observation{
		f.resourceObservation(t, work.ID{1}, work.ID{2}, now, 1), inventory,
		f.resourceObservation(t, work.ID{3}, work.ID{4}, now, 3),
	}}
	inbox, relay := new(resourceObservationInbox), new(observationRelay)
	g := Gateway{Authority: inventoryAuthority{}, Inbox: inbox, Relay: relay}
	if err := g.relay(t.Context(), f.stream, f.session); err != nil {
		t.Fatalf("connector session ended after a resource observation: %v", err)
	}
	if len(inbox.resources) != 2 || inbox.resources[0] != (work.ID{1}) || inbox.resources[1] != (work.ID{3}) ||
		inbox.other != 1 || relay.observed != 0 {
		t.Fatalf("queued resources = %v, later frames = %d, relayed = %d", inbox.resources, inbox.other, relay.observed)
	}
}

func TestGatewayQueuesOnlyBoundSignedResourceObservations(t *testing.T) {
	const other = "00000000-0000-4000-8000-000000000009"
	now := time.Now()
	denied, dropped := agentwire.Denied().Error(), ""
	cases := []struct {
		name   string
		change func(*inventoryFixture, *agentwire.Observation)
		want   string
	}{
		{"agent", func(_ *inventoryFixture, r *agentwire.Observation) { r.ReportProof.AgentId = other }, denied},
		{"session", func(_ *inventoryFixture, r *agentwire.Observation) { r.ReportProof.SessionId = other }, denied},
		{"challenge", func(_ *inventoryFixture, r *agentwire.Observation) { r.ReportProof.SessionChallenge[0] = 1 }, denied},
		{"signature", func(f *inventoryFixture, _ *agentwire.Observation) {
			f.key = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
		}, denied},
		{"expired peer", func(f *inventoryFixture, _ *agentwire.Observation) { f.session.peer.ExpiresAt = now.Add(-time.Second) }, denied},
		{"diverged", func(f *inventoryFixture, _ *agentwire.Observation) { f.session.mode = agentwire.Diverged }, dropped},
		{"unspecified mode", func(f *inventoryFixture, _ *agentwire.Observation) { f.session.mode = 0 }, dropped},
		{"two resources", func(f *inventoryFixture, r *agentwire.Observation) {
			r.Resources = append(r.Resources, f.resourceObservation(t, work.ID{5}, work.ID{2}, now, 1).Resources[0])
		}, dropped},
		{"stale", func(_ *inventoryFixture, r *agentwire.Observation) {
			r.ObservedAt = agentwire.InventoryObservation(&agentwire.Hello{}, now.Add(-3*time.Minute), nil).ObservedAt
		}, dropped},
		{"oversized", func(_ *inventoryFixture, r *agentwire.Observation) {
			r.Resources[0].PrivateUplink = string(make([]byte, 5000))
		}, dropped},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newConnectorFixture(t)
			report := f.resourceObservation(t, work.ID{1}, work.ID{2}, now, 1)
			tc.change(&f, report)
			f.signObservation(t, report)
			inbox := new(resourceObservationInbox)
			g := Gateway{Authority: inventoryAuthority{}, Inbox: inbox}
			err := g.recordResourceObservation(t.Context(), f.stream, f.session, report, now)
			if got := errorText(err); got != tc.want || len(inbox.resources) != 0 || inbox.other != 0 {
				t.Fatalf("err = %q, want %q, queued = %v", got, tc.want, inbox.resources)
			}
		})
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestGatewayReportsInboxFailureForResourceObservation(t *testing.T) {
	f := newConnectorFixture(t)
	now := time.Now()
	g := Gateway{Authority: inventoryAuthority{}, Inbox: &resourceObservationInbox{err: errors.New("inbox down")}}
	err := g.recordResourceObservation(t.Context(), f.stream, f.session, f.resourceObservation(t, work.ID{1}, work.ID{2}, now, 1), now)
	if errorText(err) != agentwire.Unavailable().Error() {
		t.Fatalf("err = %v, want unavailable", err)
	}
}

func newEdgeObservationFixture(t *testing.T) inventoryFixture {
	t.Helper()
	f := newConnectorFixture(t)
	f.session.peer.Identity.Roles = []agentwire.AgentRole{agentwire.EdgeRole}
	f.session.peer.Identity.TargetKind = agentwire.ServerTarget
	return f
}

func (f inventoryFixture) edgeObservation(t *testing.T, id work.ID, at time.Time, sequence uint64) *agentwire.Observation {
	t.Helper()
	report := f.resourceObservation(t, id, work.ID{}, at, sequence)
	item := report.Resources[0]
	item.RouteGeneration = new(item.ResourceGeneration)
	digest := work.Digest{1}
	item.AppliedWorkDigest = digest[:]
	f.signObservation(t, report)
	return report
}

func TestGatewayKeepsEdgeSessionAfterResourceObservation(t *testing.T) {
	f := newEdgeObservationFixture(t)
	now := time.Now()
	f.stream.AgentReceiver = &inventoryReceiver{reports: []*agentwire.Observation{
		f.edgeObservation(t, work.ID{1}, now, 1),
		f.resourceObservation(t, work.ID{2}, work.ID{3}, now, 2),
		f.edgeObservation(t, work.ID{3}, now, 3),
	}}
	inbox, relay := new(resourceObservationInbox), new(observationRelay)
	g := Gateway{Authority: inventoryAuthority{}, Inbox: inbox, Relay: relay}
	if err := g.relay(t.Context(), f.stream, f.session); err != nil {
		t.Fatalf("edge session ended after a resource observation: %v", err)
	}
	if len(inbox.resources) != 2 || inbox.resources[0] != (work.ID{1}) || inbox.resources[1] != (work.ID{3}) ||
		inbox.other != 0 || relay.observed != 0 {
		t.Fatalf("queued resources = %v, other frames = %d, relayed = %d", inbox.resources, inbox.other, relay.observed)
	}
}

func TestGatewayRejectsForgedOrUnboundEdgeObservation(t *testing.T) {
	for name, corrupt := range map[string]func(*testing.T, *agentwire.Observation, inventoryFixture){
		"signature": func(_ *testing.T, report *agentwire.Observation, _ inventoryFixture) {
			report.ReportProof.Signature[0] ^= 1
		},
		"agent": func(t *testing.T, report *agentwire.Observation, f inventoryFixture) {
			report.ReportProof.AgentId = (work.ID{9}).String()
			f.signObservation(t, report)
		},
		"session": func(t *testing.T, report *agentwire.Observation, f inventoryFixture) {
			report.ReportProof.SessionId = (work.ID{9}).String()
			f.signObservation(t, report)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEdgeObservationFixture(t)
			report := f.edgeObservation(t, work.ID{1}, time.Now(), 1)
			corrupt(t, report, f)
			inbox := new(resourceObservationInbox)
			g := Gateway{Authority: inventoryAuthority{}, Inbox: inbox}
			err := g.handleFrame(t.Context(), f.stream, f.session, report, nil)
			if errorText(err) != agentwire.Denied().Error() || len(inbox.resources) != 0 || inbox.other != 0 {
				t.Fatalf("invalid observation reached the inbox: error=%v, resources=%v", err, inbox.resources)
			}
		})
	}
}

func TestResourceReportsAdmitChangesAndPeriodicRefresh(t *testing.T) {
	var reports resourceReports
	now := time.Unix(1000, 0)
	first, second := work.Digest{1}, work.Digest{2}
	steps := []struct {
		name     string
		resource work.ID
		digest   work.Digest
		after    time.Duration
		want     bool
	}{
		{"first report", work.ID{1}, first, 0, true},
		{"unchanged soon", work.ID{1}, first, resourceReportRefresh - time.Second, false},
		{"unchanged refresh", work.ID{1}, first, resourceReportRefresh, true},
		{"changed too soon", work.ID{1}, second, resourceReportRefresh + resourceReportInterval - time.Second, false},
		{"changed", work.ID{1}, second, resourceReportRefresh + resourceReportInterval, true},
		{"other resource", work.ID{2}, first, resourceReportRefresh + resourceReportInterval, true},
	}
	for _, step := range steps {
		if got := reports.admit(step.resource, step.digest, now.Add(step.after)); got != step.want {
			t.Fatalf("%s: admitted = %v, want %v", step.name, got, step.want)
		}
	}
	for i := len(reports.seen); i < resourceReportTracked; i++ {
		if !reports.admit(work.ID{3, byte(i), byte(i >> 8)}, first, now) {
			t.Fatalf("resource %d was not tracked", i)
		}
	}
	later := now.Add(time.Hour)
	if reports.admit(work.ID{4}, first, later) || !reports.admit(work.ID{1}, first, later) || len(reports.seen) != resourceReportTracked {
		t.Fatalf("tracked resources = %d, want a fixed bound that still admits known resources", len(reports.seen))
	}
}

func TestConnectorCandidateReportsDoNotShareInventoryCadence(t *testing.T) {
	fixture := newConnectorFixture(t)
	l := fixture.session
	l.connection = new(connection)
	var gateway Gateway
	var inventory inventorySession
	now := time.Now()
	for i := range 5 {
		at := now.Add(time.Duration(i) * 5 * time.Second)
		gateway.inventoryLimits.admit(l.scope(), &inventory, at)
		if !gateway.admitWorkloadEvidence(l, work.ID{1}, true, at) ||
			!gateway.admitWorkloadEvidence(l, work.ID{2}, true, at) ||
			!gateway.admitWorkloadEvidence(l, work.ID{3}, true, at) {
			t.Fatalf("candidate reports were dropped on tick %d", i)
		}
	}
	if gateway.admitWorkloadEvidence(l, work.ID{1}, true, now.Add(21*time.Second)) {
		t.Fatal("a candidate reported again inside its admission interval")
	}
}

// A node that runs several Docker workloads reports each one every sweep. The
// candidate of a second application must keep its ready interval.
func TestDockerWorkloadReportsDoNotShareNodeCadence(t *testing.T) {
	l := newConnectorFixture(t).session
	l.connection = new(connection)
	var gateway Gateway
	now := time.Now()
	for i := range 5 {
		at := now.Add(time.Duration(i) * 5 * time.Second)
		if !gateway.admitWorkloadEvidence(l, work.ID{1}, false, at) ||
			!gateway.admitWorkloadEvidence(l, work.ID{2}, false, at.Add(10*time.Millisecond)) {
			t.Fatalf("a workload ready report was dropped on tick %d", i)
		}
	}
	if gateway.admitWorkloadEvidence(l, work.ID{2}, false, now.Add(21*time.Second)) {
		t.Fatal("a workload reported again inside its admission interval")
	}
}

// R-KR6: a cluster connector reports its Kubernetes route resources, which
// carry the applied route work and no transition evidence.
func TestGatewayQueuesConnectorRouteObservation(t *testing.T) {
	f := newConnectorFixture(t)
	now := time.Now()
	f.stream.AgentReceiver = &inventoryReceiver{reports: []*agentwire.Observation{
		f.edgeObservation(t, work.ID{1}, now, 1),
		f.resourceObservation(t, work.ID{2}, work.ID{3}, now, 2),
	}}
	inbox, relay := new(resourceObservationInbox), new(observationRelay)
	g := Gateway{Authority: inventoryAuthority{}, Inbox: inbox, Relay: relay}
	if err := g.relay(t.Context(), f.stream, f.session); err != nil {
		t.Fatalf("connector session ended after a route observation: %v", err)
	}
	if len(inbox.resources) != 2 || inbox.resources[0] != (work.ID{1}) || inbox.resources[1] != (work.ID{2}) || relay.observed != 0 {
		t.Fatalf("queued resources = %v, relayed = %d", inbox.resources, relay.observed)
	}
}
