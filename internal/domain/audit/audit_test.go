package audit

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type recording struct {
	allow int
	deny  int
}

func (w *recording) AppendInTx(context.Context, ports.TenantTx, ports.AuditRecord) error {
	w.allow++
	return nil
}

func (w *recording) AppendDenied(context.Context, ports.DeniedAudit) error {
	w.deny++
	return nil
}

type scoped struct {
	ports.TenantTx
	scope model.TenantScope
}

func (s scoped) Session() ports.RLSSession    { return s }
func (s scoped) Scope() model.TenantScope     { return s.scope }
func (s scoped) PrincipalID() model.SubjectID { return s.scope.Subject().ID() }
func (s scoped) TraceID() model.RequestID     { return model.RequestID{8} }

func TestOnlyRegisteredAuditFields(t *testing.T) {
	ctx := t.Context()
	subject, err := model.NewSubject(model.SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := model.NewTenantScope(subject, work.ScopeOrganization, model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}})
	if err != nil {
		t.Fatal(err)
	}
	tx := scoped{scope: scope}
	writer := &recording{}
	service := New(writer, func(operation model.Action) bool { return operation == "applyChangePlan" })
	allowed := ports.AuditRecord{SubjectID: subject.ID(), RequestID: tx.TraceID(), Action: "applyChangePlan", OperationID: model.OperationID{3}}
	if err := service.AppendInTx(ctx, tx, allowed); err != nil {
		t.Fatal(err)
	}
	denied := ports.AuditRecord{SubjectID: subject.ID(), RequestID: tx.TraceID(), Action: "applyChangePlan", Code: string(errcode.AUTH002)}
	if err := service.AppendInTx(ctx, tx, denied); err != nil {
		t.Fatal(err)
	}
	invalid := []ports.AuditRecord{
		{SubjectID: subject.ID(), RequestID: model.RequestID{0}, Action: "applyChangePlan"},
		{SubjectID: subject.ID(), RequestID: tx.TraceID(), Action: "arbitrary-input"},
		{SubjectID: subject.ID(), RequestID: tx.TraceID(), Action: "applyChangePlan", Code: "arbitrary-input"},
		{SubjectID: subject.ID(), RequestID: tx.TraceID(), Action: "applyChangePlan", Code: string(errcode.AUTH002), OperationID: model.OperationID{3}},
	}
	for _, record := range invalid {
		if err := service.AppendInTx(ctx, tx, record); !errors.Is(err, errcode.REQ006) {
			t.Errorf("invalid audit record accepted: %v", err)
		}
	}
	if err := service.AppendDenied(ctx, ports.DeniedAudit{AuditRecord: denied}); err != nil {
		t.Fatal(err)
	}
	if err := service.AppendDenied(ctx, ports.DeniedAudit{AuditRecord: allowed}); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("uncoded denial accepted: %v", err)
	}
	if writer.allow != 2 || writer.deny != 1 {
		t.Fatal("invalid records reached the writer")
	}
}

func TestIdentityEventRequiresTrustedActionAndRequest(t *testing.T) {
	installation := work.ID{1}
	subject := model.SubjectID{2}
	request := model.RequestID{3}
	_, err := NewIdentityEvent(t.Context(), installation, subject, "startLogin", "")
	if !errors.Is(err, errcode.REQ006) {
		t.Fatalf("missing request: %v", err)
	}
	ctx := ports.WithRequestID(t.Context(), request)
	event, err := NewIdentityEvent(ctx, installation, subject, "startLogin", errcode.AUTH001)
	if err != nil || event.RequestID != request || event.Code != string(errcode.AUTH001) || event.SubjectID != subject {
		t.Fatalf("invalid event: %v, %v", event, err)
	}
	_, err = NewIdentityEvent(ctx, installation, subject, "user-input", "")
	if !errors.Is(err, errcode.REQ006) {
		t.Fatalf("invalid action accepted: %v", err)
	}
	_, err = NewIdentityEvent(ctx, installation, subject, "startLogin", "user-input")
	if !errors.Is(err, errcode.REQ006) {
		t.Fatalf("invalid code accepted: %v", err)
	}
}
