package rest

import (
	"context"
	"encoding/hex"
	"net/netip"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type IdentityBackend interface {
	CountAIRequest(context.Context, model.TenantScope, model.Action, ports.RequestBudget) error
	WithSession(context.Context, ports.HumanSession) context.Context
	FindTokenReplay(context.Context, ports.TenantTx, string, string, work.Digest) (work.ID, error)
	RecordTokenReplay(context.Context, ports.TenantTx, string, string, work.Digest, work.ID) error
	AuthorizeOrganization(context.Context, work.ID, model.SubjectID) error
	ResolveEnvironment(context.Context, work.ID, work.ID, ports.Principal) (work.ID, error)
	ResolvePlanDigest(context.Context, model.TenantScope, work.Digest) (model.PlanID, error)
	ResolveApproval(context.Context, model.TenantScope, work.ID) (plans.ApprovalItem, error)
	InTenantTx(context.Context, ports.TenantScope, ports.TxMode, func(context.Context, ports.TenantTx) error) error
}

type IdentityHandlers struct {
	service    *identity.Service
	backend    IdentityBackend
	operator   model.InstallAction
	enrollment EnrollmentTokenIssuer
}

func IdentityDependencies(service *identity.Service, backend IdentityBackend, operator model.InstallAction,
	readAccess func(context.Context) (AccessState, error)) Dependencies {
	h := &IdentityHandlers{service: service, backend: backend, operator: operator}
	auditor, _ := backend.(ports.RequestAuditor)
	return Dependencies{
		RequestAudit: auditor,
		ReadAccess:   readAccess, Identity: h,
		StartLogin: h.startLogin, FinishLogin: h.finishLogin, CreateToken: h.createToken,
		BootstrapBegin: h.bootstrapBegin, BootstrapComplete: h.bootstrapComplete,
	}
}

type authSessionKey struct{}

type authenticatedSession struct {
	session ports.HumanSession
	token   secretvalue.Value
}

func authSession(ctx context.Context) authenticatedSession {
	auth, _ := ctx.Value(authSessionKey{}).(authenticatedSession)
	return auth
}

func (h *IdentityHandlers) authorize(ctx context.Context, req Authorization) (context.Context, ports.Principal, error) {
	session, err := h.service.AuthenticateSession(ctx, req.Bearer)
	if err != nil {
		observeAuthFailure(ctx, err, "invalid")
		return ctx, ports.Principal{}, err
	}
	principal, err := model.NewSubject(session.Subject, model.SubjectHuman)
	if err != nil {
		return ctx, ports.Principal{}, errcode.AUTH001
	}
	observeCredential(ctx, principal, work.ID{})
	if req.OrganizationID != "" {
		org, err := work.ParseID(req.OrganizationID)
		if err != nil {
			return ctx, ports.Principal{}, errcode.RES001
		}
		if err := h.backend.AuthorizeOrganization(ctx, org, session.Subject); err != nil {
			return ctx, ports.Principal{}, err
		}
	}
	return context.WithValue(h.backend.WithSession(ctx, session), authSessionKey{}, authenticatedSession{session: session, token: req.Bearer}), principal, nil
}

func (h *IdentityHandlers) bootstrapBegin(ctx context.Context, token secretvalue.Value, body server.BootstrapBegin) (server.BootstrapChallenge, error) {
	password := secretString(body.Password)
	defer password.Destroy()
	setup, err := h.service.BeginBootstrap(ctx, h.operator, token, password, body.Account)
	if err != nil {
		return server.BootstrapChallenge{}, err
	}
	uri, err := revealOnce(setup.TOTPURI)
	return server.BootstrapChallenge{ChallengeId: server.UID(setup.ID), TotpURI: uri, ExpiresAt: setup.ExpiresAt}, err
}

func (h *IdentityHandlers) bootstrapComplete(ctx context.Context, token secretvalue.Value, body server.BootstrapComplete) (server.BootstrapResult, error) {
	evidence := secretString(body.Totp)
	defer evidence.Destroy()
	setup, err := h.service.CompleteBootstrap(ctx, h.operator, token, model.ChallengeID(body.ChallengeId), evidence)
	if err != nil {
		return server.BootstrapResult{}, err
	}
	defer func() {
		for _, code := range setup.RecoveryCodes {
			code.Destroy()
		}
	}()
	codes := make([]string, len(setup.RecoveryCodes))
	for i, code := range setup.RecoveryCodes {
		codes[i], err = revealOnce(code)
		if err != nil {
			return server.BootstrapResult{}, err
		}
	}
	return server.BootstrapResult{SubjectRef: server.UID(setup.Subject), RecoveryCodes: codes}, nil
}

func (h *IdentityHandlers) startLogin(ctx context.Context, body server.LoginInput) (server.MFAChallenge, error) {
	password := secretString(body.Password)
	defer password.Destroy()
	source, _ := netip.ParseAddr(PeerAddress(ctx))
	login, err := h.service.BeginLoginFrom(ctx, body.Account, password, source)
	if err != nil {
		return server.MFAChallenge{}, err
	}
	challenge, err := revealOnce(login.Token)
	return server.MFAChallenge{ChallengeToken: challenge, ExpiresAt: login.ExpiresAt}, err
}

func (h *IdentityHandlers) finishLogin(ctx context.Context, body server.MFAInput) (server.SessionIssued, error) {
	challenge := secretString(body.ChallengeToken)
	defer challenge.Destroy()
	factor, value := identity.TOTP, body.Totp
	if body.RecoveryCode != nil {
		factor, value = identity.RecoveryCode, body.RecoveryCode
	}
	evidence := secretString(value)
	defer evidence.Destroy()
	session, err := h.service.FinishLogin(ctx, challenge, factor, evidence)
	return sessionResponse(session, err)
}

func (s *strictServer) getSession(ctx context.Context, _ server.GetSessionRequestObject) (server.GetSessionResponseObject, error) {
	if s.deps.Identity == nil {
		return nil, errcode.RES001
	}
	return server.GetSession200JSONResponse{Body: sessionStatus(authSession(ctx).session)}, nil
}

func (s *strictServer) reauthenticate(ctx context.Context, request server.ReauthenticateRequestObject) (server.ReauthenticateResponseObject, error) {
	if s.deps.Identity == nil {
		return nil, errcode.RES001
	}
	auth := authSession(ctx)
	password, evidence := secretString(request.Body.Password), secretString(request.Body.Totp)
	defer password.Destroy()
	defer evidence.Destroy()
	session, err := s.deps.Identity.service.Reauthenticate(ctx, auth.session, auth.token, password, evidence)
	if err != nil {
		return nil, err
	}
	token, err := revealOnce(session.Token)
	return server.Reauthenticate200JSONResponse{Body: server.SessionRotated{
		SubjectRef: server.UID(session.Session.Subject), ExpiresAt: session.Session.ExpiresAt, MfaVerified: true,
		SessionToken: token, PublicExposure: s.config.publicExposure(),
	}}, err
}

func (s *strictServer) logout(ctx context.Context, _ server.LogoutRequestObject) (server.LogoutResponseObject, error) {
	if s.deps.Identity == nil {
		return nil, errcode.RES001
	}
	return server.Logout204Response{}, s.deps.Identity.service.RevokeSession(ctx, authSession(ctx).token)
}

func (s *strictServer) startStepUp(ctx context.Context, request server.StartStepUpRequestObject) (server.StartStepUpResponseObject, error) {
	h := s.deps.Identity
	if h == nil {
		return nil, errcode.RES001
	}
	intent, err := h.stepUpIntent(ctx, *request.Body)
	if err != nil {
		return nil, err
	}
	challenge, err := h.service.Begin(ctx, authSession(ctx).session, intent, nil)
	return server.StartStepUp200JSONResponse{Body: server.StepUpChallenge{
		ChallengeId: server.UID(challenge.ID), ExpiresAt: challenge.ExpiresAt,
	}}, err
}

func (h *IdentityHandlers) stepUpIntent(ctx context.Context, body server.StepUpIntent) (ports.ActionIntent, error) {
	ref := model.ScopeRef{InstallationID: h.operator.InstallationID(), OrganizationID: uidValue(body.OrgRef),
		ProjectID: uidValue(body.ProjectRef), EnvironmentID: uidValue(body.EnvironmentRef)}
	principal := Principal(ctx)
	if body.OrgRef != nil {
		if err := h.backend.AuthorizeOrganization(ctx, ref.OrganizationID, principal.ID()); err != nil {
			return ports.ActionIntent{}, hideDenied(err)
		}
	}
	if body.Operation == "createToken" && body.EnvironmentRef != nil && body.ProjectRef == nil {
		project, err := h.backend.ResolveEnvironment(ctx, ref.OrganizationID, ref.EnvironmentID, principal)
		if err != nil {
			return ports.ActionIntent{}, err
		}
		ref.ProjectID = project
	}
	if body.ApprovalBatch != nil {
		scope, err := tenantScope(principal, ref)
		if err != nil {
			return ports.ActionIntent{}, err
		}
		items, err := h.approvalItems(ctx, scope, *body.ApprovalBatch)
		if err != nil {
			return ports.ActionIntent{}, err
		}
		return plans.ApprovalBatchIntent(ref, items)
	}
	if body.RequestDigest == nil {
		return ports.ActionIntent{}, errcode.REQ006
	}
	digest, err := requestDigest(*body.RequestDigest)
	return ports.ActionIntent{Action: model.Action(body.Operation), Digest: digest,
		Resource: ports.ScopedResource{Scope: ref, Resource: work.ResourceRef{ID: uidValue(body.TargetRef)}},
	}, err
}

func (h *IdentityHandlers) approvalItems(ctx context.Context, scope model.TenantScope, batch []server.ApprovalBatchItem) ([]plans.ApprovalItem, error) {
	items := make([]plans.ApprovalItem, 0, len(batch))
	for _, row := range batch {
		digest, err := requestDigest(row.PlanDigest)
		if err != nil {
			return nil, err
		}
		item, err := h.backend.ResolveApproval(ctx, scope, work.ID(row.ApprovalId))
		if err != nil {
			return nil, err
		}
		if digest != item.Digest {
			return nil, errcode.PLAN001
		}
		items = append(items, item)
	}
	return items, nil
}

func (s *strictServer) finishStepUp(ctx context.Context, request server.FinishStepUpRequestObject) (server.FinishStepUpResponseObject, error) {
	if s.deps.Identity == nil {
		return nil, errcode.RES001
	}
	session := authSession(ctx).session
	expires := min(time.Now().Add(90*time.Second).UnixMicro(), session.ExpiresAt.UnixMicro())
	evidence := secretString(request.Body.Totp)
	defer evidence.Destroy()
	proof, err := s.deps.Identity.service.Verify(ctx, session, model.ChallengeID(request.Body.ChallengeId), evidence)
	if err != nil {
		return nil, err
	}
	value, err := revealOnce(proof)
	if err != nil {
		return nil, err
	}
	proofValue, ok := strings.CutPrefix(value, stepUpPrefix)
	if !ok {
		return nil, errcode.PLATFORM001
	}
	return server.FinishStepUp200JSONResponse{Body: server.StepUpProofIssued{
		Proof: proofValue, ExpiresAt: time.UnixMicro(expires).UTC(),
	}}, nil
}

func requestDigest(value string) (work.Digest, error) {
	var digest work.Digest
	if len(value) != 71 || value[:7] != "sha256:" {
		return digest, errcode.REQ006
	}
	if _, err := hex.Decode(digest[:], []byte(value[7:])); err != nil {
		return digest, errcode.REQ006
	}
	return digest, nil
}

func uidValue(value *server.UID) work.ID {
	if value == nil {
		return work.ID{}
	}
	return work.ID(*value)
}

func tenantScope(principal ports.Principal, ref model.ScopeRef) (model.TenantScope, error) {
	kind := work.ScopeOrganization
	if ref.EnvironmentID != (work.ID{}) {
		kind = work.ScopeEnvironment
	} else if ref.ProjectID != (work.ID{}) {
		kind = work.ScopeProject
	}
	scope, err := model.NewTenantScope(principal, kind, ref)
	if err != nil {
		return scope, errcode.REQ006
	}
	return scope, nil
}

func secretString(value *string) secretvalue.Value {
	if value == nil {
		return secretvalue.Value{}
	}
	return secretvalue.New([]byte(*value))
}

func revealOnce(value secretvalue.Value) (result string, err error) {
	defer value.Destroy()
	err = value.Reveal(func(secret []byte) error {
		result = string(secret)
		return nil
	})
	return result, err
}

func sessionStatus(session ports.HumanSession) server.SessionStatus {
	return server.SessionStatus{SubjectRef: server.UID(session.Subject), ExpiresAt: session.ExpiresAt, MfaVerified: true}
}

func sessionResponse(session identity.IssuedSession, err error) (server.SessionIssued, error) {
	if err != nil {
		return server.SessionIssued{}, err
	}
	token, err := revealOnce(session.Token)
	return server.SessionIssued{Session: sessionStatus(session.Session), SessionToken: token}, err
}
