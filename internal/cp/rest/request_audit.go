package rest

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type requestAuditKey struct{}

type requestAudit struct {
	sink                ports.RequestAuditor
	summaries           *authenticationSummaries
	identity            *IdentityHandlers
	entry               ports.RequestAudit
	principal           ports.Principal
	grant               work.ID
	org                 work.ID
	explicit            bool
	installationWritten bool
	listener, reason    string
	source              netip.Addr
	credentialFailure   *identity.AuthFailure
}

func (s *strictServer) newRequestAudit(op operation, r *http.Request) *requestAudit {
	entry := ports.RequestAudit{Action: model.Action(op.id)}
	_, source := requestPeer(r)
	params := chi.RouteContext(r.Context()).URLParams
	entry.PathIDs = make(map[string]string, len(params.Keys))
	for i, name := range params.Keys {
		value := params.Values[i]
		if _, err := work.ParseID(value); err == nil {
			entry.PathIDs[name] = value
		}
	}
	org, _ := work.ParseID(entry.PathIDs["orgId"])
	return &requestAudit{sink: s.deps.RequestAudit, identity: s.deps.Identity, entry: entry,
		summaries: s.authenticationSummaries, listener: op.surface.listenerName(), source: source.Unmap(),
		org: org, explicit: chi.URLParam(r, "orgId") != ""}
}

func (a *requestAudit) ObserveOrganization(org work.ID) {
	if !a.explicit {
		a.org = org
	}
}

func (a *requestAudit) ObserveSubject(subject ports.SubjectID) {
	a.entry.Subject = subject
}

func (a *requestAudit) ObserveInstallationAudit() {
	a.installationWritten = true
}

func requestPeer(r *http.Request) (string, netip.Addr) {
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	source, _ := netip.ParseAddr(peer)
	return peer, source
}

func (s *strictServer) observeRejectedRequest(r *http.Request, op operation) {
	if s.deps.RequestAudit == nil || s.deps.Identity == nil || op.surface != management {
		return
	}
	token, err := bearer(r.Header)
	if err != nil {
		return
	}
	defer token.Destroy()
	_, _, _ = s.deps.Identity.authenticateCredential(r.Context(), Authorization{Bearer: token})
}

func (s surface) listenerName() string {
	if s == unix {
		return "unix"
	}
	return "management"
}

func observeCredential(ctx context.Context, principal ports.Principal, grant work.ID) {
	if a, ok := ctx.Value(requestAuditKey{}).(*requestAudit); ok && !a.principal.Valid() {
		a.principal, a.grant = principal, grant
	}
}

func observeAuthFailure(ctx context.Context, err error, reason string) {
	a, ok := ctx.Value(requestAuditKey{}).(*requestAudit)
	if !ok || a.principal.Valid() || errcode.Of(err) != errcode.AUTH001 {
		return
	}
	a.reason = reason
	var failure *identity.AuthFailure
	if errors.As(err, &failure) {
		a.reason = failure.Reason
		a.credentialFailure = failure
	}
}

func (a *requestAudit) write(ctx context.Context, status int) error {
	entry := a.entry
	loginFailure := status == http.StatusUnauthorized && entry.Action == "startLogin"
	if status == http.StatusUnauthorized && !loginFailure && !a.principal.Valid() && entry.Subject == (ports.SubjectID{}) {
		now, request := time.Now(), ports.RequestIDFromContext(ctx)
		if failure := a.credentialFailure; failure != nil && failure.Credential != (work.ID{}) {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
			a.summaries.recordCredentialFailure(ctx, now, request, authenticationSummaryKey{
				reason: failure.Reason, credential: failure.Credential, org: failure.Organization,
			}, failure.Subject)
			return nil
		}
		reason := a.reason
		if reason == "" {
			reason = "invalid"
		}
		a.summaries.add(now, request, authenticationSummaryKey{listener: a.listener, reason: reason}, a.source)
		return nil
	}
	if !loginFailure && !a.principal.Valid() && entry.Subject == (ports.SubjectID{}) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if a.principal.Valid() {
		entry.Subject = a.principal.ID()
		entry.Organization = a.organization(ctx)
	}
	if entry.Organization == (work.ID{}) && a.installationWritten {
		return nil
	}
	return a.sink.AppendRequestAudit(ctx, entry)
}

func (a *requestAudit) organization(ctx context.Context) work.ID {
	if a.org == (work.ID{}) {
		return work.ID{}
	}
	if a.principal.Kind() == model.SubjectAutomation && a.grant == a.org {
		return a.org
	}
	if a.principal.Kind() == model.SubjectHuman && a.identity != nil &&
		a.identity.backend.AuthorizeOrganization(ctx, a.org, a.principal.ID()) == nil {
		return a.org
	}
	return work.ID{}
}

type auditResponseWriter struct {
	http.ResponseWriter
	ctx      context.Context
	audit    *requestAudit
	wrote    bool
	recorded bool
}

func (w *auditResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *auditResponseWriter) WriteHeader(status int) {
	if !w.wrote && status >= 200 {
		w.wrote = true
		_ = w.record(w.ctx, status)
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *auditResponseWriter) Write(data []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

func (w *auditResponseWriter) record(ctx context.Context, status int) error {
	if w.recorded {
		return nil
	}
	w.recorded = true
	err := w.audit.write(ctx, status)
	if err != nil {
		slog.ErrorContext(ctx, "request audit write failed", "requestId", work.ID(ports.RequestIDFromContext(ctx)).String(), "error", err)
	}
	return err
}
