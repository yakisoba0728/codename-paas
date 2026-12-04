//go:build integration

package postgres_test

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestSignerObservationWatermarkLedger(t *testing.T) {
	lab := newConnectorLedger(t)
	agent, service, other := mustID(t, connectorAgent), mustID(t, connectorService), mustID(t, connectorApp)
	scope := postgres.AgentScope{Installation: lab.installation, Org: lab.org, Agent: agent}
	identity := postgres.AgentIdentityRow{Trust: 1, Enrollment: 2}
	checkpoint := postgres.AgentCheckpointRow{Instance: work.ID{1}, Session: work.ID{2}, Counter: 3}
	authority := func(run func(*postgres.AgentTx) error) error {
		return lab.signer.InAgentTx(lab.ctx, scope, false, run)
	}
	confirm := func() {
		require(t, authority(func(tx *postgres.AgentTx) error { return tx.SaveCheckpoint(lab.ctx, identity, checkpoint) }))
	}
	step := postgres.KubernetesStepEvidence{ManagedStepEvidence: postgres.ManagedStepEvidence{
		Agent: agent, Service: service, Enrollment: identity.Enrollment}}
	step.Lease.Key = lab.step(0)
	check := func(resource work.ID, want uint64) {
		t.Helper()
		step.Service = resource
		lab.sign(0, func(tx *postgres.SigningStepTx) error {
			session, counter, floor, err := tx.ObservationFloor(lab.ctx, step)
			require(t, err)
			if session != checkpoint.Session || counter != checkpoint.Counter || floor != want {
				t.Fatalf("floor for %s = %s, %d, %d; want %s, %d, %d", resource, session, counter, floor,
					checkpoint.Session, checkpoint.Counter, want)
			}
			return nil
		})
	}
	heartbeat := func(sequence uint64, marks ...postgres.ObservationWatermark) error {
		return authority(func(tx *postgres.AgentTx) error {
			return tx.RecordObservationWatermarks(lab.ctx, checkpoint.Session, sequence, marks, time.Now().Add(time.Minute))
		})
	}
	first, second := postgres.ObservationWatermark{Resource: service, Sequence: 8}, postgres.ObservationWatermark{Resource: other, Sequence: 9}
	confirm()
	check(service, 0)
	require(t, heartbeat(10, first, second))
	check(service, 8)
	check(other, 9)
	confirm() // An acknowledged receipt within the session preserves the heartbeat.
	if !errors.Is(heartbeat(10, first), errcode.AGENT003) {
		t.Fatal("heartbeat replay was accepted")
	}
	check(other, 9)
	require(t, heartbeat(11, second))
	check(service, 0)
	first.Sequence, second.Sequence = 7, 10
	if !errors.Is(heartbeat(12, second, first), errcode.AGENT003) {
		t.Fatal("an omitted resource reappeared with a regressed sequence")
	}
	check(other, 9)
	first.Sequence = 8
	require(t, heartbeat(12, first, second))
	check(service, 8)
	checkpoint.Session = work.ID{4}
	confirm()
	check(service, 0)
	first.Sequence = 1
	require(t, heartbeat(2, first))
	check(service, 1)
	check(other, 0)

	var bypass bool
	require(t, lab.admin.QueryRow(lab.ctx, `
SELECT has_table_privilege('codename_worker','codename.agent_observation_watermarks','SELECT,INSERT,UPDATE,DELETE')
    OR has_column_privilege('codename_worker','codename.agent_progress_checkpoints','observation_heartbeat_sequence','UPDATE')`).Scan(&bypass))
	if bypass {
		t.Fatal("worker can use signer-owned observation watermarks")
	}
}
