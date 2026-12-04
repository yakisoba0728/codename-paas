package rest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/routers"
	"github.com/go-chi/chi/v5"

	"github.com/codename-dev/codename/internal/cp/rest/middleware"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

//go:generate go run ./internal/genexposure

type surface uint8

const (
	management surface = iota + 1
	unix
	webhook
)

type exposure struct {
	surface surface
	id      string
}

type Routers struct {
	management              http.Handler
	unix                    http.Handler
	webhook                 http.Handler
	authenticationSummaries *authenticationSummaries
}

func New(ctx context.Context, config Config, deps Dependencies) (*Routers, error) {
	origin, err := middleware.ManagementOrigin(config.ManagementOrigin)
	if err != nil {
		return nil, err
	}
	if err := deps.validate(); err != nil {
		return nil, err
	}
	doc, err := server.GetSpec()
	if err != nil {
		return nil, err
	}
	if err := doc.Validate(ctx); err != nil {
		return nil, err
	}
	operations, err := catalog(doc)
	if err != nil {
		return nil, err
	}
	mcpOperations := catalogMCP(operations)
	for key, op := range operations {
		if !deps.exposes(op) {
			delete(operations, key)
		}
	}
	service := newStrictServer(config, deps, operations)
	receiveWebhook := configuredWebhookReceiver(config, operations, deps.ReceiveWebhook)
	service.webhookAvailable = receiveWebhook != nil
	service.mcpOperations = mcpOperations
	listeners := &Routers{}
	if deps.RequestAudit != nil {
		service.authenticationSummaries = newAuthenticationSummaries(deps.RequestAudit)
		listeners.authenticationSummaries = service.authenticationSummaries
	}
	listeners.management, err = register(service, management, origin, operations)
	if err != nil {
		return nil, err
	}
	listeners.unix, err = register(service, unix, middleware.UnixOrigin(), operations)
	if err != nil {
		return nil, err
	}
	listeners.webhook = webhookRouter(receiveWebhook)
	return listeners, nil
}

func configuredWebhookReceiver(config Config, operations map[routeKey]operation, receive ReceiveWebhook) ReceiveWebhook {
	if !config.WebhookListener || !config.publicExposure() || operations[routeKey{http.MethodPost, webhookPath}].surface != webhook {
		return nil
	}
	return receive
}

func newStrictServer(config Config, deps Dependencies, operations map[routeKey]operation) *strictServer {
	s := &strictServer{config: config, deps: deps}
	for _, op := range operations {
		if op.id == "issueTailnetJoin" && op.surface == management {
			s.tailnetJoinAvailable = true
			break
		}
	}
	return s
}

func (d Dependencies) exposes(op operation) bool {
	switch {
	case isHierarchyOperation(op.id, op.policy):
		return d.Identity != nil && d.Hierarchy != nil
	case op.id == "planAppRestart":
		return d.PlanAppRestart != nil
	case isBackupRead(op.id):
		return d.BackupResources != nil
	case isBackupConfiguration(op.id):
		return d.PlanOperations != nil && d.BackupResources != nil
	case op.id == "issueTailnetJoin":
		return d.Edge != nil && d.Edge.TailnetClaim != nil && d.Identity != nil
	case edgeOperation(op.id):
		return d.Edge != nil && d.Edge.Inventory != nil
	case specOperation(op.id):
		return d.Edge != nil && d.Edge.Specs != nil
	case plans.EdgeConfiguration(model.Action(op.id)):
		return d.Edge != nil && d.Edge.ConfigurationTarget != nil && d.PlanOperations != nil
	case isSupplyOperation(op.id):
		return !missingSupply(op.id, d)
	case op.id == "verifyCluster" && d.ResolveCluster != nil:
		return true
	case fleetPolicy(op.id, op.policy):
		return d.exposesFleet(op.id)
	case isApprovalOperation(op.id):
		return d.Releases != nil && d.PlanOperations != nil && d.Identity != nil
	case isReleasePolicy(op.policy):
		return d.Releases != nil
	case isPlanPolicy(op.policy):
		return d.PlanOperations != nil
	default:
		return true
	}
}

func (d Dependencies) exposesFleet(action string) bool {
	if d.Fleet == nil {
		return false
	}
	switch {
	case model.FleetPlan(model.Action(action)):
		return d.Fleet.Subjects != nil && d.PlanOperations != nil
	case action == "releaseAgentQuarantine":
		return d.Fleet.Quarantine != nil && d.Identity != nil
	case action == "approveEnrollment":
		return d.Fleet.Enrollment != nil && d.Identity != nil
	case action == "explainPlacement":
		return d.Fleet.Placement != nil
	default:
		return d.Fleet.Reader != nil
	}
}

type operation struct {
	exposure
	route  routers.Route
	policy string
}

type routeKey struct{ method, path string }

func catalog(doc *openapi3.T) (map[routeKey]operation, error) {
	strict := reflect.TypeFor[server.StrictServerInterface]()
	operations := make(map[routeKey]operation, len(exposedOperations))
	for path, item := range doc.Paths.Map() {
		for method, contract := range item.Operations() {
			entry, ok := exposedOperations[contract.OperationID]
			if !ok {
				continue
			}
			policy, _ := contract.Extensions["x-codename-policy"].(string)
			if err := checkExposure(entry, strict, contract, policy); err != nil {
				return nil, fmt.Errorf("%s: %w", contract.OperationID, err)
			}
			if entry.surface == webhook && (method != http.MethodPost || path != webhookPath) {
				return nil, errors.New("GitHub webhook contract does not match the raw-body route")
			}
			route := routers.Route{Spec: doc, Path: path, PathItem: item, Method: method, Operation: contract}
			operations[routeKey{method, path}] = operation{entry, route, policy}
		}
	}
	if len(operations) != len(exposedOperations) {
		return nil, errors.New("exposure does not match the OpenAPI operation catalog")
	}
	return operations, nil
}

func checkExposure(entry exposure, strict reflect.Type, contract *openapi3.Operation, policy string) error {
	if _, ok := strict.MethodByName(contract.OperationID); !ok || contract.Extensions["x-stability"] != "alpha" || policy == "" {
		return errors.New("exposure requires a generated strict handler, policy and alpha contract")
	}
	switch entry.surface {
	case unix:
		mcp, _ := contract.Extensions["x-codename-mcp"].(map[string]any)
		if contract.Servers != nil && len(*contract.Servers) == 1 &&
			(*contract.Servers)[0].URL == "http://unix.invalid" && mcp["exposure"] == "excluded" &&
			(policy == "local-operator" || policy == "local-setup") {
			return nil
		}
	case management:
		if contract.Servers == nil && (policy == "human" || policy == "human-fresh-mfa" ||
			policy == "credentials" || policy == "login-proof" ||
			policy == "human-mfa" || backupExposurePolicy(entry.id, policy) || isReleasePolicy(policy) || isPlanPolicy(policy) || fleetPolicy(entry.id, policy) ||
			(policy == "operations:read" && entry.id == "getOperation") || verificationPolicy(contract.OperationID, policy) || isHierarchyOperation(entry.id, policy) || supplyPolicy(entry.id, policy) || edgeExposurePolicy(entry.id, policy)) {
			return nil
		}
	case webhook:
		if entry.id == "receiveGitHubWebhook" && policy == "github-signed-trigger" &&
			contract.Servers != nil && len(*contract.Servers) == 1 {
			return nil
		}
	}
	return errors.New("operation policy or server does not match the listener")
}

func backupExposurePolicy(action, permission string) bool {
	return (isBackupConfiguration(action) && permission == "backups:write") ||
		(isBackupRead(action) && (permission == "backups:read" || permission == "applications:read"))
}

func edgeExposurePolicy(action, permission string) bool {
	if !edgeOperation(action) && !specOperation(action) && !plans.EdgeConfiguration(model.Action(action)) {
		return false
	}
	rule, ok := policy.Lookup(model.Action(action))
	return ok && rule.Permission == permission
}

func verificationPolicy(operation, policy string) bool {
	return (operation == "VerifyCluster" && policy == "inventory:read") ||
		(operation == "VerifyRoute" && policy == "routes:read") ||
		(operation == "VerifyProviderAccount" && policy == "providers:read")
}

type operationKey struct{}

func register(service *strictServer, listener surface, origin middleware.Origin, operations map[routeKey]operation) (http.Handler, error) {
	mux := chi.NewRouter()
	mux.Use(requestMetadata)
	mux.NotFound(notFound)
	mux.MethodNotAllowed(notFound)

	strict := server.NewStrictHandlerWithOptions(server.StrictServerInterface(service), []server.StrictMiddlewareFunc{service.authorize(listener)}, server.StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  badRequest,
		ResponseErrorHandlerFunc: writeProblem,
	})
	all := chi.NewRouter()
	server.HandlerWithOptions(strict, server.ChiServerOptions{BaseRouter: all, ErrorHandlerFunc: badRequest})
	registered := 0
	err := chi.Walk(all, func(method, path string, handler http.Handler, wrapped ...func(http.Handler) http.Handler) error {
		op, ok := operations[routeKey{method, path}]
		if !ok || op.surface != listener {
			return nil
		}
		if len(wrapped) != 0 {
			return fmt.Errorf("generated route %s has unexpected middleware", op.route.Operation.OperationID)
		}
		mux.Method(method, path, service.boundary(origin, op, handler))
		registered++
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, op := range operations {
		if op.surface == listener {
			registered--
		}
	}
	if registered != 0 {
		return nil, errors.New("exposed operation is missing a generated HTTP route")
	}
	if listener == management && service.deps.Identity != nil {
		service.registerMCPMetadata(mux, origin, operations)
	}
	return mux, nil
}

func (s *strictServer) boundary(origin middleware.Origin, op operation, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), operationKey{}, op)
		if s.deps.RequestAudit != nil {
			audit := s.newRequestAudit(op, r)
			peer, _ := requestPeer(r)
			ctx = ports.WithRequestAuditObserver(ctx, audit.ObserveOrganization, audit.ObserveSubject, audit.ObserveInstallationAudit)
			ctx = context.WithValue(ctx, peerAddressKey{}, peer)
			ctx = context.WithValue(ctx, requestAuditKey{}, audit)
			w = &auditResponseWriter{ResponseWriter: w, ctx: ctx, audit: audit}
		}
		r = r.WithContext(ctx)
		if err := origin.Check(r); err != nil {
			writeProblem(w, r, err)
			return
		}
		if isStreamOperation(op.id) {
			w.Header().Add("Vary", "Accept")
		}
		data, err := validateRequest(w, r, op)
		if err != nil {
			s.observeRejectedRequest(r, op)
			writeProblem(w, r, err)
			return
		}
		defer clear(data)
		next.ServeHTTP(w, r)
	})
}

func notFound(w http.ResponseWriter, r *http.Request) {
	writeProblem(w, r, errcode.RES001)
}
