package ports

import (
	"context"
	"net/netip"

	"github.com/codename-dev/codename/internal/platform/work"
)

type RequestAudit struct {
	Organization work.ID
	Subject      SubjectID
	Action       Action
	Code         string
	PathIDs      map[string]string
	Listener     string
	Reason       string
	Source       netip.Addr
	Credential   work.ID
}

type RequestAuditor interface {
	AppendRequestAudit(context.Context, RequestAudit) error
}

type auditOrganizationKey struct{}

// WithAuditOrganization records the organization reached by an implicit target lookup.
func WithAuditOrganization(ctx context.Context, observe func(work.ID)) context.Context {
	return context.WithValue(ctx, auditOrganizationKey{}, observe)
}

func ObserveAuditOrganization(ctx context.Context, org work.ID) {
	if observe, ok := ctx.Value(auditOrganizationKey{}).(func(work.ID)); ok {
		observe(org)
	}
}

func HasRequestAudit(ctx context.Context) bool {
	return ctx.Value(auditOrganizationKey{}) != nil
}
