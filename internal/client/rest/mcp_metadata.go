package rest

import (
	"context"
	"net/http"

	openapi "github.com/codename-dev/codename/internal/gen/openapi/client"
)

const MCPMetadataStatus = http.StatusNoContent

// MCPToolGrant reads transport metadata on the management access resource.
func MCPToolGrant(ctx context.Context, client *Client) (*http.Response, error) {
	return client.GetAccess(ctx, nil, metadataRequest)
}

// MCPPlanOrigin reads the authorized plan's original operation without its body.
func MCPPlanOrigin(ctx context.Context, client *Client, id openapi.PlanId) (*http.Response, error) {
	return client.GetChangePlan(ctx, id, nil, metadataRequest)
}

// Reuse the generated resource URL and the management client's bearer handling.
func metadataRequest(_ context.Context, request *http.Request) error {
	request.Method = http.MethodOptions
	return nil
}
