package ports

import (
	"context"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

type RequestAudit struct {
	Organization work.ID
	Subject      SubjectID
	Action       Action
	Code         string
	PathIDs      map[string]string
}

type AuthenticationSummary struct {
	RequestID    RequestID
	Organization work.ID
	OpenedAt     time.Time
	Listener     string
	Reason       string
	Sources      []netip.Addr
	Count        uint64
	Credential   work.ID
	Subject      SubjectID
}

type RequestAuditor interface {
	AppendRequestAudit(context.Context, RequestAudit) error
	AppendAuthenticationSummaries(context.Context, []AuthenticationSummary) error
	StartAuthenticationSummaryRun(context.Context, work.ID, time.Time) error
	EndAuthenticationSummaryRun(context.Context, work.ID) error
}

type RequestAuditObserver interface {
	ObserveOrganization(work.ID)
	ObserveSubject(SubjectID)
	ObserveInstallationAudit()
}

type requestAuditObserverKey struct{}

type requestAuditCallbacks struct {
	organization func(work.ID)
	subject      func(SubjectID)
	installation func()
}

func (observer requestAuditCallbacks) ObserveOrganization(org work.ID)  { observer.organization(org) }
func (observer requestAuditCallbacks) ObserveSubject(subject SubjectID) { observer.subject(subject) }
func (observer requestAuditCallbacks) ObserveInstallationAudit()        { observer.installation() }

func WithRequestAuditObserver(ctx context.Context, organization func(work.ID), subject func(SubjectID), installation func()) context.Context {
	return context.WithValue(ctx, requestAuditObserverKey{}, requestAuditCallbacks{
		organization: organization, subject: subject, installation: installation,
	})
}

func RequestAuditObserverFromContext(ctx context.Context) RequestAuditObserver {
	observer, _ := ctx.Value(requestAuditObserverKey{}).(RequestAuditObserver)
	return observer
}

func ObserveAuditOrganization(ctx context.Context, org work.ID) {
	if observer := RequestAuditObserverFromContext(ctx); observer != nil {
		observer.ObserveOrganization(org)
	}
}

func HasRequestAudit(ctx context.Context) bool {
	return RequestAuditObserverFromContext(ctx) != nil
}
