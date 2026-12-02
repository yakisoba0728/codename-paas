package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/ports"
)

func TestOpen_InvalidConfiguration(t *testing.T) {
	for _, test := range []struct {
		name string
		dsn  string
		role Role
		max  int32
	}{
		{"empty DSN", "", API, 1},
		{"invalid DSN", "postgres://[", API, 1},
		{"zero connections", "host=localhost", API, 0},
		{"migrator role", "host=localhost", "codename_migrator", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, err := Open(t.Context(), test.dsn, test.role, test.max)
			if store != nil || !errors.Is(err, ErrPoolConfiguration) {
				t.Fatalf("Open returned %v, %v", store, err)
			}
		})
	}
}

func TestOpen_Canceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	store, err := Open(ctx, "postgres://test@127.0.0.1:1/codename", API, 1)
	if store != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("Open returned %v, %v", store, err)
	}
}

func TestInTenantTx_InvalidInputs(t *testing.T) {
	var store Store
	callback := func(context.Context, ports.TenantTx) error {
		t.Fatal("transaction opened for invalid input")
		return nil
	}
	for _, test := range []struct {
		name  string
		scope ports.TenantScope
		mode  ports.TxMode
		want  error
	}{
		{"missing scope", ports.TenantScope{}, ports.ReadOnly, ErrTenantScope},
		{"invalid mode", scopeA, 0, ErrTxMode},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := store.InTenantTx(t.Context(), test.scope, test.mode, callback)
			if !errors.Is(err, test.want) {
				t.Fatalf("InTenantTx error = %v, want %v", err, test.want)
			}
		})
	}
	if err := store.InTenantTx(t.Context(), scopeA, ports.ReadOnly, nil); !errors.Is(err, ErrTxCallback) {
		t.Fatalf("nil callback error = %v", err)
	}
}

func TestTenantTx_UnwiredRowPortsFailClosed(t *testing.T) {
	ctx := t.Context()
	var tx ports.TenantTx = &tenantTx{}
	_, getPlan := tx.Plans().GetForApply(ctx, ports.PlanID{})
	_, getOp := tx.Operations().Get(ctx, ports.OperationID{})
	_, trust := tx.Trust().TrustGeneration(ctx)
	_, inventory := tx.Inventory().Target(ctx, ports.ID{})
	_, workloads := tx.Workloads().Resource(ctx, ports.ID{})
	_, routes := tx.Routes().Route(ctx, ports.ID{})
	_, observations := tx.Observations().Observation(ctx, ports.ID{})
	_, secrets := tx.Secrets().SecretVersion(ctx, ports.ID{})
	_, acquire := tx.StepLeases().Acquire(ctx, ports.StepKey{})
	_, renew := tx.StepLeases().Renew(ctx, ports.LeaseFence{})
	for _, err := range []error{
		getPlan, getOp, trust, inventory, workloads, routes, observations, secrets, acquire, renew,
		tx.Plans().Insert(ctx, ports.ChangePlan{}), tx.Plans().Consume(ctx, ports.ConsumeEvidence{}),
		tx.Operations().InsertAuthorized(ctx, ports.AuthorizedOperation{}),
		tx.Operations().SetPhase(ctx, ports.OperationID{}, ports.LeaseFence{}, ports.PhaseChange{}),
		tx.Outbox().InsertNotice(ctx, ports.DispatchNotice{}),
		tx.StepLeases().Complete(ctx, ports.LeaseFence{}, ports.StepReceipt{}),
	} {
		if !errors.Is(err, ErrRowsUnavailable) {
			t.Errorf("unwired port returned %v", err)
		}
	}
}
