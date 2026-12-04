package rest

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/cp/rest/release"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type Config struct {
	ManagementOrigin string
	AccessProfile    string
	TLSTermination   string
	IsolationProfile string
	ListenAddress    string
	ListenPort       int
	WebhookListener  bool
}

func (c Config) publicExposure() bool { return c.AccessProfile == "public" }

type AccessState struct {
	Ready                 bool
	AdminMFAConfigured    bool
	LoginRateLimitEnabled bool
	DREvidenceConfigured  bool
	RestoreLocked         bool
	// UpgradeLocked is the installation's upgrade write hold, and
	// UpgradeInProgress tells that a live root tool still works on it (D-058).
	UpgradeLocked     bool
	UpgradeInProgress bool
	HistoryRegressed  bool
	AvailableVersion  string
	MinSafeVersion    string
}

type Dependencies struct {
	RequestAudit              ports.RequestAuditor
	Fleet                     *Fleet
	ReceiveWebhook            ReceiveWebhook
	Releases                  *release.Service
	PlanOperations            *release.PlanOperations
	ReadOperation             OperationReader
	PlanAppRestart            RestartPlanner
	Hierarchy                 ports.HierarchyReader
	OrganizationAI            ports.OrganizationAIWriter
	StreamSource              StreamSource
	History                   ports.HistoryReader
	HierarchyInstallation     work.ID
	HierarchyCursorKey        work.Digest
	Identity                  *IdentityHandlers
	ReadAccess                func(context.Context) (AccessState, error)
	Authorize                 func(context.Context, Authorization) (ports.Principal, error)
	StartLogin                func(context.Context, server.LoginInput) (server.MFAChallenge, error)
	FinishLogin               func(context.Context, server.MFAInput) (server.SessionIssued, error)
	CreateToken               func(context.Context, server.CreateTokenRequestObject) (server.TokenIssued, error)
	BootstrapBegin            func(context.Context, secretvalue.Value, server.BootstrapBegin) (server.BootstrapChallenge, error)
	BootstrapComplete         func(context.Context, secretvalue.Value, server.BootstrapComplete) (server.BootstrapResult, error)
	ResolveCluster            ClusterResolver
	VerifyRoute               func(context.Context, ports.Principal, server.VerifyRouteRequestObject) (server.Verification, error)
	VerifyProviderAccount     func(context.Context, ports.Principal, server.VerifyProviderAccountRequestObject) (server.Verification, error)
	BackupResources           *BackupResources
	BackupDestinationVerifier ports.BackupDestinationVerifier
	Supply                    *SupplyDependencies
	Edge                      *EdgeServices
}

func (d Dependencies) validate() error {
	if d.ReadAccess == nil || (d.Authorize == nil && d.Identity == nil) || d.StartLogin == nil || d.FinishLogin == nil ||
		d.CreateToken == nil || d.BootstrapBegin == nil || d.BootstrapComplete == nil {
		return errors.New("REST services are incomplete")
	}
	return nil
}

type strictServer struct {
	mcpOperations           []model.Action
	authenticationSummaries *authenticationSummaries
	server.UnexposedStrictServer
	config               Config
	deps                 Dependencies
	tailnetJoinAvailable bool
	webhookAvailable     bool
}

var _ server.StrictServerInterface = (*strictServer)(nil)

func (s *strictServer) accessStatus(state AccessState) server.AccessStatus {
	status := server.AccessStatus{
		ManagementOrigin:         s.config.ManagementOrigin,
		AccessProfile:            server.AccessStatusAccessProfile(s.config.AccessProfile),
		PublicExposure:           s.config.publicExposure(),
		ListenAddresses:          []string{s.config.ListenAddress},
		ListenPorts:              []int{s.config.ListenPort},
		ManagementTlsTermination: server.AccessStatusManagementTlsTermination(s.config.TLSTermination),
		IsolationProfile:         server.AccessStatusIsolationProfile(s.config.IsolationProfile),
		AdminMfaConfigured:       state.AdminMFAConfigured,
		LoginRateLimitEnabled:    state.LoginRateLimitEnabled,
		DrEvidenceConfigured:     new(state.DREvidenceConfigured),
		TailnetJoinAvailable:     new(s.tailnetJoinAvailable),
		RestoreLocked:            new(state.RestoreLocked),
		UpgradeFailureLocked:     new(state.upgradeFailed()),
	}
	if reason := state.writeLockReason(); reason != "" {
		status.WriteLockReason = new(server.AccessStatusWriteLockReason(reason))
	}
	if state.AvailableVersion != "" {
		status.AvailableVersion, status.MinSafeVersion = new(state.AvailableVersion), new(state.MinSafeVersion)
	}
	return status
}

func (s AccessState) writeLockReason() string {
	switch {
	case s.HistoryRegressed:
		return "cp-history-regressed"
	case s.RestoreLocked:
		return "restore"
	case s.upgradeFailed():
		return "upgrade-failed"
	case s.UpgradeLocked:
		return "upgrade-in-progress"
	default:
		return ""
	}
}

func (s AccessState) upgradeFailed() bool { return s.UpgradeLocked && !s.UpgradeInProgress }

func (s *strictServer) tailnetReady(ctx context.Context) bool {
	return s.tailnetJoinAvailable && (s.deps.Edge == nil || s.deps.Edge.TailnetReady == nil || s.deps.Edge.TailnetReady(ctx))
}

func (s *strictServer) getAccess(ctx context.Context, _ server.GetAccessRequestObject) (server.GetAccessResponseObject, error) {
	state, err := s.deps.ReadAccess(ctx)
	status := s.accessStatus(state)
	status.TailnetJoinAvailable = new(err == nil && s.tailnetReady(ctx))
	return server.GetAccess200JSONResponse{Body: status}, err
}

func (s *strictServer) getOnboardingStatus(ctx context.Context, _ server.GetOnboardingStatusRequestObject) (server.GetOnboardingStatusResponseObject, error) {
	state, err := s.deps.ReadAccess(ctx)
	phase := server.OnboardingStatusPhasePending
	if state.Ready {
		phase = server.OnboardingStatusPhaseReady
	}
	status := s.accessStatus(state)
	status.TailnetJoinAvailable = new(err == nil && s.tailnetReady(ctx))
	return server.GetOnboardingStatus200JSONResponse{
		Body: server.OnboardingStatus{Phase: phase, Access: status},
	}, err
}

func (s *strictServer) startLogin(ctx context.Context, request server.StartLoginRequestObject) (server.StartLoginResponseObject, error) {
	body, err := s.deps.StartLogin(ctx, *request.Body)
	body.PublicExposure = s.config.publicExposure()
	return server.StartLogin200JSONResponse{Body: body}, err
}

func (s *strictServer) finishLogin(ctx context.Context, request server.FinishLoginRequestObject) (server.FinishLoginResponseObject, error) {
	body, err := s.deps.FinishLogin(ctx, *request.Body)
	body.PublicExposure = s.config.publicExposure()
	return server.FinishLogin200JSONResponse{Body: body}, err
}

func (s *strictServer) createToken(ctx context.Context, request server.CreateTokenRequestObject) (server.CreateTokenResponseObject, error) {
	body, err := s.deps.CreateToken(ctx, request)
	body.PublicExposure = s.config.publicExposure()
	return server.CreateToken201JSONResponse{Body: body,
		Headers: server.CreateToken201ResponseHeaders{CacheControl: new("no-store")}}, err
}

func (s *strictServer) bootstrapBegin(ctx context.Context, request server.BootstrapBeginRequestObject) (server.BootstrapBeginResponseObject, error) {
	body, err := s.deps.BootstrapBegin(ctx, setupBearer(ctx), *request.Body)
	return server.BootstrapBegin200JSONResponse{Body: body}, err
}

func (s *strictServer) bootstrapComplete(ctx context.Context, request server.BootstrapCompleteRequestObject) (server.BootstrapCompleteResponseObject, error) {
	body, err := s.deps.BootstrapComplete(ctx, setupBearer(ctx), *request.Body)
	return server.BootstrapComplete200JSONResponse{Body: body}, err
}

func (s *strictServer) verifyRoute(ctx context.Context, request server.VerifyRouteRequestObject) (server.VerifyRouteResponseObject, error) {
	scope, err := s.edgeScope(ctx, request.OrgId, request.ProjectId, request.EnvironmentId)
	if err != nil {
		return nil, err
	}
	if _, err := edgeGet(ctx, s.deps.Edge, scope, request.RouteId, s.deps.Edge.Inventory.Routes); err != nil {
		return nil, err
	}
	if s.deps.VerifyRoute == nil {
		return nil, errcode.PLATFORM002
	}
	body, err := s.deps.VerifyRoute(ctx, Principal(ctx), request)
	return server.VerifyRoute200JSONResponse(body), err
}

func (s *strictServer) verifyProviderAccount(ctx context.Context, request server.VerifyProviderAccountRequestObject) (server.VerifyProviderAccountResponseObject, error) {
	scope, err := s.edgeScope(ctx, request.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	if _, err := edgeGet(ctx, s.deps.Edge, scope, request.ProviderAccountId, s.deps.Edge.Inventory.ProviderAccounts); err != nil {
		return nil, err
	}
	if s.deps.VerifyProviderAccount == nil {
		if s.deps.Edge == nil {
			return nil, errcode.RES001
		}
		body, err := s.storedProviderVerification(ctx, request)
		return server.VerifyProviderAccount200JSONResponse(body), err
	}
	body, err := s.deps.VerifyProviderAccount(ctx, Principal(ctx), request)
	return server.VerifyProviderAccount200JSONResponse(body), err
}
