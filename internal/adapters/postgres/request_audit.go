package postgres

import (
	"context"
	"encoding/json"
	"net/netip"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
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
	fields := requestAuditFields{Code: entry.Code, PathIDs: entry.PathIDs}
	if entry.Organization == (work.ID{}) && entry.Subject != (ports.SubjectID{}) {
		fields.SubjectRef = work.ID(entry.Subject).String()
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	return s.inTx(ctx, pgx.TxOptions{}, func(rows *identityRows) error {
		if entry.Organization == (work.ID{}) {
			return databaseError("could not append installation request audit", rows.q.WriteInstallationAudit(ctx,
				sqlgen.WriteInstallationAuditParams{
					InstallationID: postgresID(s.installation), RequestID: request, Action: string(entry.Action),
					Decision: auditResult(entry.Code), SafeFields: data,
				}))
		}
		org := postgresID(entry.Organization)
		if err := rows.q.BindIdentityOrganization(ctx, org); err != nil {
			return databaseError("could not bind audit organization", err)
		}
		return databaseError("could not append organization request audit", rows.q.RecordOrganizationRequestAudit(ctx,
			sqlgen.RecordOrganizationRequestAuditParams{
				OrgID: org, RequestID: request, SubjectActor: postgresID(work.ID(entry.Subject)),
				Action: string(entry.Action), Result: auditResult(entry.Code), SafeFields: data,
			}))
	})
}

type requestAuditFields struct {
	Code       string            `json:"code,omitempty"`
	PathIDs    map[string]string `json:"pathIds,omitempty"`
	SubjectRef string            `json:"subjectRef,omitempty"`
}

type authenticationSummaryRow struct {
	RequestID    string         `json:"request_id"`
	OccurredAt   time.Time      `json:"occurred_at"`
	SafeFields   map[string]any `json:"safe_fields"`
	SubjectActor string         `json:"subject_actor,omitempty"`
}

func (s *IdentityStore) AppendAuthenticationSummaries(ctx context.Context, entries []ports.AuthenticationSummary) error {
	groups := make(map[work.ID][]authenticationSummaryRow)
	for _, entry := range entries {
		fields := map[string]any{"code": errcode.AUTH001, "count": entry.Count}
		switch {
		case entry.Credential == (work.ID{}):
			fields["listener"] = entry.Listener
			fields["reason"] = entry.Reason
			fields["summaryKey"] = entry.Listener + "/" + entry.Reason
			fields["sources"] = append([]netip.Addr{}, entry.Sources...)
		case entry.Organization == (work.ID{}):
			fields["reason"] = entry.Reason
			fields["summaryKey"] = entry.Credential.String()
			fields["credentialRef"] = entry.Credential.String()
			fields["subjectRef"] = work.ID(entry.Subject).String()
		default:
			fields["credentialRef"] = entry.Credential.String()
		}
		row := authenticationSummaryRow{
			RequestID: work.ID(entry.RequestID).String(), OccurredAt: entry.OpenedAt, SafeFields: fields,
		}
		if entry.Subject != (ports.SubjectID{}) {
			row.SubjectActor = work.ID(entry.Subject).String()
		}
		groups[entry.Organization] = append(groups[entry.Organization], row)
	}
	return s.inTx(ctx, pgx.TxOptions{}, func(rows *identityRows) error {
		for org, batch := range groups {
			if err := rows.appendAuthenticationSummaries(ctx, org, batch); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *identityRows) appendAuthenticationSummaries(ctx context.Context, org work.ID, batch []authenticationSummaryRow) error {
	data, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	if org == (work.ID{}) {
		return databaseError("could not append installation authentication summaries", r.q.RecordInstallationAuthenticationSummaries(ctx,
			sqlgen.RecordInstallationAuthenticationSummariesParams{InstallationID: postgresID(r.owner.installation), Summaries: data}))
	}
	orgID := postgresID(org)
	if err := r.q.BindIdentityOrganization(ctx, orgID); err != nil {
		return databaseError("could not bind authentication summary organization", err)
	}
	return databaseError("could not append organization authentication summaries", r.q.RecordOrganizationAuthenticationSummaries(ctx,
		sqlgen.RecordOrganizationAuthenticationSummariesParams{OrgID: orgID, Summaries: data}))
}
