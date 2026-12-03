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
	sink       ports.RequestAuditor
	identity   *IdentityHandlers
	entry      ports.RequestAudit
	principal  ports.Principal
	grant      work.ID
	org        work.ID
	explicit   bool
	authFailed bool
}

func (s *strictServer) newRequestAudit(op operation, r *http.Request) *requestAudit {
	entry := ports.RequestAudit{Action: model.Action(op.id), Listener: op.surface.listenerName()}
	_, source := requestPeer(r)
	entry.Source = source.Unmap()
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
		org: org, explicit: chi.URLParam(r, "orgId") != ""}
}

func (a *requestAudit) observeOrganization(org work.ID) {
	if !a.explicit {
		a.org = org
	}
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
	a.authFailed = true
	a.entry.Reason = reason
	var failure *identity.AuthFailure
	if errors.As(err, &failure) {
		a.entry.Reason = failure.Reason
		a.entry.Credential = failure.Credential
		a.entry.Organization = failure.Organization
	}
}

func (a *requestAudit) write(ctx context.Context, status int) error {
	entry := a.entry
	if status == http.StatusUnauthorized && !a.principal.Valid() {
		if !a.authFailed {
			entry.Reason = "invalid"
		}
	} else if a.principal.Valid() {
		entry.Subject = a.principal.ID()
		entry.Organization = a.organization(ctx)
	} else {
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
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	err := w.audit.write(ctx, status)
	if err != nil {
		slog.ErrorContext(ctx, "request audit write failed", "requestId", work.ID(ports.RequestIDFromContext(ctx)).String(), "error", err)
	}
	return err
}
