package bootstrap

import (
	"context"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func (a agentAuthority) quarantineScope(ref ports.IdentityQuarantineRef) postgres.AgentScope {
	return postgres.AgentScope{Installation: a.installation, Org: ref.OrganizationID, Agent: ref.AgentID}
}

func (a agentAuthority) ActiveQuarantine(ctx context.Context, ref ports.IdentityQuarantineRef) (record ports.IdentityQuarantine, active bool, err error) {
	err = a.store.InAgentTx(ctx, a.quarantineScope(ref), false, func(tx *postgres.AgentTx) error {
		record, active, err = tx.ActiveQuarantine(ctx, ref)
		return err
	})
	return record, active, err
}

func (a agentAuthority) RecordQuarantine(ctx context.Context, record ports.IdentityQuarantine) error {
	if !trust.ValidIdentityQuarantine(record) {
		return cpipc.ErrDenied
	}
	return a.store.InAgentTx(ctx, a.quarantineScope(record.Ref), false, func(tx *postgres.AgentTx) error {
		return tx.RecordQuarantine(ctx, record)
	})
}
