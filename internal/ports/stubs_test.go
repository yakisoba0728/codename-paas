package ports

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestRepositoryStubFailsClosedAndReturnsCallbackError(t *testing.T) {
	subject, err := model.NewSubject(SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := model.NewTenantScope(subject, work.ScopeOrganization, model.ScopeRef{InstallationID: ID{2}, OrganizationID: ID{3}})
	if err != nil {
		t.Fatal(err)
	}
	callbackErr := errors.New("callback failed")
	callback := func(context.Context, TenantTx) error { return callbackErr }
	ctx := t.Context()
	if err := (RepositoryStub{}).InTenantTx(ctx, scope, ReadWrite, callback); !errors.Is(err, ErrUnconfiguredPort) {
		t.Fatalf("unconfigured port returned %v", err)
	}
	stub := RepositoryStub{Tenant: func(callCtx context.Context, got TenantScope, mode TxMode, fn func(context.Context, TenantTx) error) error {
		if callCtx != ctx || got != scope || mode != ReadWrite {
			t.Error("transaction binding changed")
		}
		return fn(callCtx, nil)
	}}
	if err := stub.InTenantTx(ctx, scope, ReadWrite, callback); !errors.Is(err, callbackErr) {
		t.Fatalf("lost callback error: %v", err)
	}
}
