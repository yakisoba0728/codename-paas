// Package audit permits only operation identifiers, registered decisions and typed references.
package audit

import (
	"context"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// The denied sink must use a trusted installation context, never the attempted tenant as a routing grant.
type Writer interface {
	AppendInTx(context.Context, ports.TenantTx, ports.AuditRecord) error
	AppendDenied(context.Context, ports.DeniedAudit) error
}

type Service struct {
	writer Writer
	allows func(model.Action) bool
}

var _ ports.Audit = Service{}

func New(writer Writer, allows func(model.Action) bool) Service {
	return Service{writer: writer, allows: allows}
}

func (a Service) AppendInTx(ctx context.Context, tx ports.TenantTx, record ports.AuditRecord) error {
	session := tx.Session()
	if !session.Scope().Valid() || record.SubjectID != session.PrincipalID() ||
		record.RequestID != session.TraceID() || !validResult(record) {
		return errcode.REQ006
	}
	if a.writer == nil || a.allows == nil || !a.allows(record.Action) || record.RequestID == (model.RequestID{}) {
		return errcode.REQ006
	}
	return a.writer.AppendInTx(ctx, tx, record)
}

func validResult(record ports.AuditRecord) bool {
	if record.Code == "" {
		return true
	}
	_, registered := errcode.Lookup(errcode.Code(record.Code))
	return registered && record.OperationID == (model.OperationID{})
}

func (a Service) AppendDenied(ctx context.Context, denied ports.DeniedAudit) error {
	_, registered := errcode.Lookup(errcode.Code(denied.Code))
	if a.writer == nil || a.allows == nil || !a.allows(denied.Action) ||
		denied.RequestID == (model.RequestID{}) || !registered || denied.OperationID != (model.OperationID{}) {
		return errcode.REQ006
	}
	return a.writer.AppendDenied(ctx, denied)
}

type IdentityEvent struct {
	InstallationID work.ID
	RequestID      model.RequestID
	SubjectID      model.SubjectID
	Action         model.Action
	Code           string
}

func NewIdentityEvent(ctx context.Context, installation work.ID, subject model.SubjectID, action model.Action, code errcode.Code) (IdentityEvent, error) {
	request := RequestID(ctx)
	if installation == (work.ID{}) || request == (model.RequestID{}) {
		return IdentityEvent{}, errcode.REQ006
	}
	switch action {
	case "issueBootstrapToken", "bootstrapBegin", "bootstrapComplete", "startLogin", "finishLogin", "recoverAccount",
		"refreshSession", "reauthenticate", "logout", "revokeSubjectCredentials", "startStepUp", "finishStepUp", "createToken", "revokeToken":
	default:
		return IdentityEvent{}, errcode.REQ006
	}
	if code != "" {
		if _, valid := errcode.Lookup(code); !valid {
			return IdentityEvent{}, errcode.REQ006
		}
	}
	return IdentityEvent{InstallationID: installation, RequestID: request, SubjectID: subject, Action: action, Code: string(code)}, nil
}

type requestKey struct{}

func WithRequestID(ctx context.Context, request model.RequestID) context.Context {
	return context.WithValue(ctx, requestKey{}, request)
}

func RequestID(ctx context.Context) model.RequestID {
	request, _ := ctx.Value(requestKey{}).(model.RequestID)
	return request
}
