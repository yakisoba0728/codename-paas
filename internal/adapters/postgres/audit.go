package postgres

import (
	"context"
	"encoding/json"

	"github.com/codename-dev/codename/internal/domain/audit"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

var _ audit.Writer = (*IdentityStore)(nil)

func auditFields(subject ports.SubjectID, code string) []byte {
	fields := make(map[string]string, 2)
	if subject != (ports.SubjectID{}) {
		fields["subjectRef"] = work.ID(subject).String()
	}
	if code != "" {
		fields["code"] = code
	}
	data, _ := json.Marshal(fields)
	return data
}

func auditResult(code string) string {
	if code == "" {
		return "allowed"
	}
	return "denied"
}

func writeInstallationAudit(ctx context.Context, q *sqlgen.Queries, event audit.IdentityEvent) error {
	return databaseError("could not append installation audit", q.WriteInstallationAudit(ctx, sqlgen.WriteInstallationAuditParams{
		InstallationID: postgresID(event.InstallationID), RequestID: postgresID(work.ID(event.RequestID)),
		Action: string(event.Action), Decision: auditResult(event.Code), SafeFields: auditFields(event.SubjectID, event.Code),
	}))
}

func (s *IdentityStore) AppendDenied(ctx context.Context, denied ports.DeniedAudit) error {
	if !denied.Scope.Valid() || denied.Scope.Ref().InstallationID != s.installation ||
		denied.Scope.Subject().ID() != denied.SubjectID || denied.Scope.Ref().OrganizationID == (work.ID{}) {
		return ErrTenantScope
	}
	// REST writes the public error after response mapping, including path IDs.
	if ports.HasRequestAudit(ctx) {
		return nil
	}
	return s.InTenantTx(ports.WithRequestID(ctx, denied.RequestID), denied.Scope, ports.ReadWrite,
		func(ctx context.Context, tx ports.TenantTx) error {
			return s.AppendInTx(ctx, tx, denied.AuditRecord)
		})
}

func (s *IdentityStore) AppendInTx(ctx context.Context, transaction ports.TenantTx, record ports.AuditRecord) error {
	tx, ok := transaction.(*tenantTx)
	if !ok || s.store != tx.store || s.installation != tx.session.scope.Ref().InstallationID ||
		record.SubjectID != tx.session.PrincipalID() || record.RequestID != tx.session.TraceID() {
		return ErrTenantScope
	}
	subject := record.SubjectID
	if record.Code != "" {
		subject = ports.SubjectID{}
	}
	return databaseError("could not append tenant audit", tx.queries.WriteTenantAudit(ctx, sqlgen.WriteTenantAuditParams{
		OrgID: postgresID(tx.session.scope.Ref().OrganizationID), SubjectActor: postgresID(work.ID(subject)),
		OperationID: postgresID(work.ID(record.OperationID)), RequestID: postgresID(work.ID(record.RequestID)),
		Action: string(record.Action), Result: auditResult(record.Code), SafeFields: auditFields(ports.SubjectID{}, record.Code),
	}))
}

func (r *identityRows) AppendTokenAudit(ctx context.Context, record ports.AuditRecord) error {
	return r.owner.AppendInTx(ctx, r.tenant, record)
}
