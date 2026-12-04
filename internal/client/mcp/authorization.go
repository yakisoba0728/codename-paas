package mcp

import (
	"context"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/codename-dev/codename/internal/client/rest"
	openapi "github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

type toolGrant struct {
	sets       []string
	operations map[string]bool
}

func fetchToolGrant(ctx context.Context, api *openapi.ClientWithResponses) (toolGrant, error) {
	ctx, cancel := context.WithTimeout(ctx, restTimeout)
	defer cancel()
	response, err := rest.MCPToolGrant(ctx, api)
	if err != nil {
		return toolGrant{}, errTransport
	}
	defer func() { _ = response.Body.Close() }()
	sets := strings.Split(response.Header.Get("Codename-MCP-Toolsets"), ",")
	if response.StatusCode != rest.MCPMetadataStatus || slices.ContainsFunc(sets, func(set string) bool {
		return !slices.Contains(knownSets, set)
	}) {
		return toolGrant{}, errTransport
	}
	operations := map[string]bool{}
	for action := range strings.SplitSeq(response.Header.Get("Codename-MCP-Operations"), ",") {
		operations[action] = true
	}
	return toolGrant{sets: sets, operations: operations}, nil
}

type planScope struct {
	origins map[string]bool
	read    bool
}

func (scope planScope) check(ctx context.Context, api *openapi.ClientWithResponses, args object,
	readOnly bool, problem *jsonschema.Resolved) (*mcpsdk.CallToolResult, error) {
	value, usesPlan := args["planId"]
	// The shared read toolset can review plans from any origin the API allows.
	if !usesPlan || (readOnly && scope.read) {
		return nil, nil
	}
	raw, _ := value.(string)
	plan, err := work.ParseID(raw)
	if err != nil {
		return nil, invalidParams()
	}
	response, err := rest.MCPPlanOrigin(ctx, api, openapi.PlanId(plan))
	if err != nil {
		return nil, internalError()
	}
	if response.StatusCode != rest.MCPMetadataStatus {
		failure, err := readResponse(response.StatusCode, response.Header.Get("Content-Type"), response.Body)
		if err != nil || response.StatusCode < 400 || failure.media != problemMedia {
			return nil, internalError()
		}
		return problemResult(decodeObject(failure.body), failure.status, problem)
	}
	_ = response.Body.Close()
	if scope.origins[response.Header.Get("Codename-MCP-Original-Operation")] {
		return nil, nil
	}
	denied, err := errcode.ToProblem(errcode.AI002, response.Header.Get(rest.RequestIDHeader))
	if err != nil {
		return nil, internalError()
	}
	return &mcpsdk.CallToolResult{StructuredContent: denied, IsError: true}, nil
}
