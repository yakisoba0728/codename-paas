package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func TestCheckpointGenerationChangesClearJournalProof(t *testing.T) {
	ctx, signer := openFixture(t, Signer)
	org := scopeA.Ref().OrganizationID
	agent := workID("00000000-0000-4000-8000-0000000000a6")
	writes := map[string]func(*AgentTx, AgentCheckpointRow) error{
		"gateway": func(ledger *AgentTx, old AgentCheckpointRow) error {
			gateway := GatewaySessionTx{tx: ledger.tx, node: GatewayNode{
				Peer: ports.PeerIdentity{OrganizationID: org, AgentID: agent}, Enrollment: 2, Generation: 1,
			}}
			return gateway.Confirm(ctx, old.Session, old.Instance, 1, false)
		},
		"authority": func(ledger *AgentTx, old AgentCheckpointRow) error {
			return ledger.SaveCheckpoint(ctx, AgentIdentityRow{Enrollment: 2, Trust: 1}, old)
		},
		"return": func(ledger *AgentTx, _ AgentCheckpointRow) error {
			return ledger.carryReturnCheckpoint(ctx, AgentIdentityRow{Enrollment: 1, Trust: 1}, CompleteReplacement{Enrollment: 2, Now: time.Now()})
		},
	}
	for name, write := range writes {
		t.Run(name, func(t *testing.T) { assertCheckpointProofReset(t, ctx, signer, org, agent, write) })
	}
}

func assertCheckpointProofReset(t *testing.T, ctx context.Context, signer *Store, org, agent work.ID,
	write func(*AgentTx, AgentCheckpointRow) error) {
	t.Helper()
	rollback := errors.New("restore fixture identity")
	err := signer.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := sqlgen.New(tx).SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: postgresID(org)}); err != nil {
			return err
		}
		ledger := &AgentTx{tx: tx, scope: AgentScope{Org: org, Agent: agent}}
		old, err := ledger.Checkpoint(ctx, AgentIdentityRow{Trust: 1, Enrollment: 1})
		if err != nil {
			return err
		}
		if old.Session == (work.ID{}) || old.Instance == (work.ID{}) {
			t.Fatal("fixture has no active journal")
		}
		if err := ledger.RecordJournalProof(ctx, old.Session, 1, 1, old.Counter); err != nil {
			return err
		}
		if err := write(ledger, old); err != nil {
			return err
		}
		var cleared bool
		err = tx.QueryRow(ctx, `SELECT enrollment_generation=2 AND journal_proven_counter IS NULL AND journal_proven_at IS NULL
FROM agent_progress_checkpoints WHERE (org_id,agent_id)=($1,$2)`, org, agent).Scan(&cleared)
		if err != nil {
			return err
		}
		if !cleared {
			t.Fatal("generation change retained the journal proof")
		}
		return rollback
	})
	wantError(t, err, rollback)
}
