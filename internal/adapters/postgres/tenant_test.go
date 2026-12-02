package postgres

import (
	"context"
	"errors"
	"testing"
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
	callback := func(context.Context, TenantTx) error {
		t.Fatal("transaction opened for invalid input")
		return nil
	}
	for _, test := range []struct {
		name  string
		scope TenantScope
		mode  TxMode
		want  error
	}{
		{"organization missing", TenantScope{SubjectID: scopeA.SubjectID}, ReadOnly, ErrTenantScope},
		{"subject missing", TenantScope{OrgID: scopeA.OrgID}, ReadOnly, ErrTenantScope},
		{"zero ID", TenantScope{OrgID: "00000000-0000-0000-0000-000000000000", SubjectID: scopeA.SubjectID}, ReadWrite, ErrTenantScope},
		{"invalid delimiters", TenantScope{OrgID: "00000000_0000_4000_8000_00000000000a", SubjectID: scopeA.SubjectID}, ReadWrite, ErrTenantScope},
		{"invalid mode", scopeA, 0, ErrTxMode},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := store.InTenantTx(t.Context(), test.scope, test.mode, callback)
			if !errors.Is(err, test.want) {
				t.Fatalf("InTenantTx error = %v, want %v", err, test.want)
			}
		})
	}
	if err := store.InTenantTx(t.Context(), scopeA, ReadOnly, nil); !errors.Is(err, ErrTxCallback) {
		t.Fatalf("nil callback error = %v", err)
	}
}
