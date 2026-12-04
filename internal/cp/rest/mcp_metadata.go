package rest

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/codename-dev/codename/internal/cp/rest/middleware"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

const mcpToolGrantOperation = "getMCPToolGrant"

func catalogMCP(operations map[routeKey]operation) []model.Action {
	var actions []model.Action
	for _, op := range operations {
		mcp, _ := op.route.Operation.Extensions["x-codename-mcp"].(map[string]any)
		if mcp["exposure"] == "tool" {
			actions = append(actions, model.Action(op.id))
		}
	}
	slices.Sort(actions)
	return actions
}

// The stdio transport uses authenticated OPTIONS on existing management resources
// for credential metadata. These requests do not add CLI commands or MCP tools.
func (s *strictServer) registerMCPMetadata(mux *chi.Mux, origin middleware.Origin, operations map[routeKey]operation) {
	access := routeKey{http.MethodGet, "/api/v1/access"}
	if op, ok := operations[access]; ok {
		op.id = mcpToolGrantOperation
		mux.Method(http.MethodOptions, access.path, s.boundary(origin, op, s.mcpMetadata(op.id, s.mcpToolGrant)))
	}
	plan := routeKey{http.MethodGet, "/api/v1/change-plans/{planId}"}
	if op, ok := operations[plan]; ok {
		mux.Method(http.MethodOptions, plan.path, s.boundary(origin, op, s.mcpMetadata(op.id, s.mcpPlanOrigin)))
	}
}

type mcpMetadataHandler func(context.Context, http.Header, *http.Request, identity.AuthenticatedToken) error

func (s *strictServer) mcpMetadata(operation string, respond mcpMetadataHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, err := bearer(r.Header)
		if err != nil {
			writeProblem(w, r, err)
			return
		}
		defer token.Destroy()
		peer, _ := requestPeer(r)
		ctx := context.WithValue(r.Context(), peerAddressKey{}, peer)
		ctx, credential, err := s.deps.Identity.authenticateCredential(ctx, Authorization{Operation: operation, Bearer: token})
		if err == nil && credential.Kind != identity.TokenAI {
			err = errcode.AUTH002
		}
		if err == nil {
			err = respond(ctx, w.Header(), r, credential)
		}
		if err != nil {
			writeProblem(w, r, hideDenied(err))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func (s *strictServer) mcpToolGrant(_ context.Context, header http.Header, _ *http.Request, credential identity.AuthenticatedToken) error {
	var allowed []string
	for _, action := range s.mcpOperations {
		if mcpGranted(action, credential) {
			allowed = append(allowed, string(action))
		}
	}
	header.Set("Codename-MCP-Toolsets", strings.Join(credential.Toolsets, ","))
	header.Set("Codename-MCP-Operations", strings.Join(allowed, ","))
	return nil
}

func mcpGranted(action model.Action, credential identity.AuthenticatedToken) bool {
	rule, known := policy.Lookup(action)
	if !known || !slices.ContainsFunc(rule.Toolsets, func(set string) bool { return slices.Contains(credential.Toolsets, set) }) {
		return false
	}
	// These operations authorize against the original action and plan instead
	// of a standalone token permission. Apply uses the original risk as well.
	if action == "getChangePlan" || action == "applyChangePlan" {
		return true
	}
	return slices.Contains(credential.Permissions, rule.Permission) &&
		policy.RiskRank(credential.Risk) >= policy.RiskRank(rule.Risk)
}

func (s *strictServer) mcpPlanOrigin(ctx context.Context, header http.Header, r *http.Request, credential identity.AuthenticatedToken) error {
	id, err := work.ParseID(chi.URLParam(r, "planId"))
	if err != nil {
		return errcode.REQ001
	}
	action, err := s.deps.PlanOperations.OriginalAction(ctx, credential.Principal, model.PlanID(id))
	if err != nil {
		return err
	}
	header.Set("Codename-MCP-Original-Operation", string(action))
	return nil
}
