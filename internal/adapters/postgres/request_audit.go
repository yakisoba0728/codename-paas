package postgres

import (
	"context"
	"encoding/json"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

var _ ports.RequestAuditor = (*IdentityStore)(nil)

func (s *IdentityStore) AppendRequestAudit(ctx context.Context, entry ports.RequestAudit) error {
	request := postgresID(work.ID(ports.RequestIDFromContext(ctx)))
	if !request.Valid {
		return ErrTenantScope
	}
	fields, err := json.Marshal(struct {
		Code    string            `json:"code,omitempty"`
		PathIDs map[string]string `json:"pathIds,omitempty"`
	}{entry.Code, entry.PathIDs})
	if err != nil {
		return err
	}
	return s.inTx(ctx, pgx.TxOptions{}, func(rows *identityRows) error {
		q := rows.q
		if entry.Organization == (work.ID{}) {
			input := sqlgen.RecordInstallationRequestAuditParams{
				RequestID: request, Action: string(entry.Action), Result: auditResult(entry.Code), SafeFields: fields,
				Listener: entry.Listener, Reason: entry.Reason, CredentialID: postgresID(entry.Credential),
			}
			if entry.Reason != "" {
				input.SafeFields = auditFields(ports.SubjectID{}, entry.Code)
				if entry.Source.IsValid() {
					input.SourceIp = &entry.Source
				}
			}
			return databaseError("could not append installation request audit", q.RecordInstallationRequestAudit(ctx, input))
		}
		org := postgresID(entry.Organization)
		if err := q.BindIdentityOrganization(ctx, org); err != nil {
			return databaseError("could not bind audit organization", err)
		}
		if entry.Credential != (work.ID{}) {
			return databaseError("could not summarize revoked credential", q.SummarizeRevokedOrganizationCredential(ctx,
				sqlgen.SummarizeRevokedOrganizationCredentialParams{RequestID: request, CredentialID: postgresID(entry.Credential)}))
		}
		if entry.Code != "" {
			entry.Subject = ports.SubjectID{}
		}
		return databaseError("could not append organization request audit", q.RecordOrganizationRequestAudit(ctx,
			sqlgen.RecordOrganizationRequestAuditParams{
				OrgID: org, RequestID: request, SubjectActor: postgresID(work.ID(entry.Subject)),
				Action: string(entry.Action), Result: auditResult(entry.Code), SafeFields: fields,
			}))
	})
}
