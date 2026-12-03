//go:build integration

package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func checkPGApproverMFA(t *testing.T, ctx context.Context, admin *pgx.Conn, store *postgres.PlanStore,
	backend *postgres.IdentityStore, service *plans.Service, scope model.TenantScope, session ports.HumanSession) {
	t.Helper()
	var recentMFA time.Time
	require(t, admin.QueryRow(ctx, "SELECT recent_mfa_at FROM codename.human_sessions WHERE id=$1", session.ID.String()).Scan(&recentMFA))
	_, err := admin.Exec(ctx, "UPDATE codename.human_sessions SET recent_mfa_at=$1 WHERE id=$2", time.Time{}, session.ID.String())
	require(t, err)
	defer func() {
		_, err := admin.Exec(ctx, "UPDATE codename.human_sessions SET recent_mfa_at=$1 WHERE id=$2", recentMFA, session.ID.String())
		require(t, err)
	}()

	resource := ports.ScopedResource{Scope: scope.Ref()}
	err = backend.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		rows, err := store.InTenant(tx)
		if err != nil {
			return err
		}
		boundary, err := rows.Boundary(ctx, scope.Subject(), "listApproval", resource, nil)
		if err != nil {
			return err
		}
		_, err = policy.Evaluate(boundary.Access, scope.Subject(), "listApproval", resource, boundary.Policy, false)
		return err
	})
	expectCode(t, err, errcode.AUTH003)
	err = service.DecideApproval(ctx, plans.ApprovalRequest{
		Scope: scope, Session: session, RequestID: model.RequestID(newFixtureID(t)),
		Items: []plans.ApprovalItem{{ID: newFixtureID(t), PlanID: model.PlanID(newFixtureID(t)), Digest: ports.Digest{1}}},
	})
	expectCode(t, err, errcode.AUTH003)
}
