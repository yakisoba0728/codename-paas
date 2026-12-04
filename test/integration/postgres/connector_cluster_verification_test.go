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

func TestConnectorVerificationRejectsPreviousSession(t *testing.T) {
	lab := newConnectorLedger(t)
	scope := postgres.AgentScope{Installation: lab.installation, Org: lab.org, Agent: mustID(t, connectorAgent)}
	old, current := newFixtureID(t), newFixtureID(t)
	started := time.Now()
	admit := func(session work.ID) {
		t.Helper()
		require(t, lab.signer.InAgentTx(lab.ctx, scope, false, func(tx *postgres.AgentTx) error {
			require(t, tx.SaveCheckpoint(lab.ctx, postgres.AgentIdentityRow{Trust: 1, Enrollment: 2},
				postgres.AgentCheckpointRow{Instance: old, Session: session}))
			require(t, tx.ConfirmClusterBinding(lab.ctx, session, "cluster-verification-fixture"))
			require(t, tx.ConfirmWorkloadCapabilities(lab.ctx, session, false, true, false))
			return tx.RecordWorkloadLease(lab.ctx, session, started.Add(time.Minute))
		}))
	}
	report := func(session work.ID, sequence uint64, verified bool) error {
		return lab.signer.InAgentTx(lab.ctx, scope, false, func(tx *postgres.AgentTx) error {
			return tx.RecordClusterVerification(lab.ctx, session, sequence, started, verified)
		})
	}
	verified := func(want bool) {
		t.Helper()
		var positive bool
		require(t, lab.admin.QueryRow(lab.ctx, `SELECT cluster_verified_at IS NOT NULL
FROM codename.agent_progress_checkpoints WHERE org_id=$1 AND agent_id=$2`, observationOrg, connectorAgent).Scan(&positive))
		if positive != want {
			t.Fatalf("verified cluster binding is %t, want %t", positive, want)
		}
	}
	admit(old)
	require(t, report(old, 1, true))
	verified(true)
	admit(current)
	verified(false)
	if err := report(old, 2, true); !errors.Is(err, errcode.AGENT003) {
		t.Fatalf("an earlier session's cluster verification was accepted: %v", err)
	}
	verified(false)
	require(t, report(current, 1, true))
	verified(true)
	require(t, report(current, 2, false))
	verified(false)
}
