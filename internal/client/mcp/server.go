package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	openapi "github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
)

const (
	protocolVersion = "2026-07-28"
	maxInputFrame   = 128 << 10
	restTimeout     = 15 * time.Second
	MaxTextBudget   = 64 << 10
)

var (
	errInvalidInput = errors.New(string(errcode.MCP001))
	errTransport    = errors.New(string(errcode.MCP002))
)

// ServeStdio runs one MCP session from an OpenAPI 3.1 JSON document.
// CLI wiring supplies the scoped AI client with JSON response negotiation.
func ServeStdio(ctx context.Context, spec io.Reader, api *openapi.ClientWithResponses, toolsets []string) error {
	return ServeStdioWithBudget(ctx, spec, api, toolsets, untrustedTextBudget)
}

func ServeStdioWithBudget(ctx context.Context, spec io.Reader, api *openapi.ClientWithResponses, toolsets []string, budget int) error {
	if api == nil || api.ClientInterface == nil || budget < 1 || budget > MaxTextBudget {
		return errTransport
	}
	server, err := newServer(spec, api, toolsets, budget)
	if err != nil {
		return err
	}
	if err := server.Run(ctx, &mcpsdk.StdioTransport{MaxLineLength: maxInputFrame}); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errTransport
	}
	return nil
}

func newServer(spec io.Reader, api *openapi.ClientWithResponses, toolsets []string, budget int) (*mcpsdk.Server, error) {
	tools, problemSchema, err := loadCatalog(spec, toolsets)
	if err != nil {
		return nil, err
	}
	server := mcpsdk.NewServer(&mcpsdk.Implementation{Name: "codename", Version: "0.1.0"},
		&mcpsdk.ServerOptions{SupportedProtocolVersions: []string{protocolVersion}})
	server.AddReceivingMiddleware(sanitizeToolErrors)
	for _, t := range tools {
		t.textLimit = budget
		server.AddTool(&mcpsdk.Tool{
			Name:         t.MCP.Name,
			Description:  t.Summary,
			InputSchema:  t.input.Schema(),
			OutputSchema: t.output.Schema(),
			Annotations: &mcpsdk.ToolAnnotations{
				ReadOnlyHint:    t.Risk == "read",
				DestructiveHint: new(t.Risk != "read"),
			},
		}, t.handler(api, problemSchema))
	}
	return server, nil
}

func sanitizeToolErrors(next mcpsdk.MethodHandler) mcpsdk.MethodHandler {
	return func(ctx context.Context, method string, req mcpsdk.Request) (mcpsdk.Result, error) {
		result, err := next(ctx, method, req)
		var rpcErr *jsonrpc.Error
		if method == "tools/call" && errors.As(err, &rpcErr) && rpcErr.Code == jsonrpc.CodeInvalidParams {
			return nil, invalidParams()
		}
		return result, err
	}
}

func invalidParams() *jsonrpc.Error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: errInvalidInput.Error()}
}

func internalError() *jsonrpc.Error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: errTransport.Error()}
}

func (t tool) handler(api *openapi.ClientWithResponses, problem *jsonschema.Resolved) mcpsdk.ToolHandler {
	return func(ctx context.Context, req *mcpsdk.CallToolRequest) (*mcpsdk.CallToolResult, error) {
		raw := req.Params.Arguments
		if len(raw) == 0 {
			raw = json.RawMessage("{}")
		}
		args := decodeObject(raw)
		if args == nil || !validSchema(t.input, args) {
			return nil, invalidParams()
		}
		ctx, cancel := context.WithTimeout(ctx, restTimeout)
		defer cancel()
		response, err := t.call(ctx, api, raw)
		if errors.Is(err, errInvalidInput) {
			return nil, invalidParams()
		}
		if err != nil {
			return nil, internalError()
		}
		return t.result(response, args, problem)
	}
}
