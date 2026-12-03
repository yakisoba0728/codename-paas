package egress

import (
	"context"
	"net/http"
)

// Scoped binds outbound calls to egress without exposing a general HTTP client
// to provider adapters. The scope comes from approved provider configuration.
func Scoped(client Egress, followRedirects bool) func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error) {
	return func(ctx context.Context, scope, method, address string, header map[string][]string, body []byte) (int, map[string][]string, []byte, error) {
		destination, err := ApproveDestination(scope)
		if err != nil {
			return 0, nil, nil, err
		}
		response, err := client.Do(ctx, destination, BoundedRequest{Method: method, URL: address, Header: header, Body: body, FollowRedirects: followRedirects})
		return response.Status, response.Header, response.Body, err
	}
}

// Downloads returns bounded GET bodies inside one approved repository scope.
// Redirects and error pages come back as statuses; only a 200 body must fit
// the caller's limit.
func Downloads(client Egress, scope string) (func(context.Context, string, int64) (int, []byte, error), error) {
	destination, err := ApproveDestination(scope)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, address string, limit int64) (int, []byte, error) {
		if limit <= 0 || limit > maxDownload {
			return 0, nil, ErrRequest
		}
		request := BoundedRequest{Method: http.MethodGet, URL: address, Limit: max(limit, maxBody)}
		response, err := client.Do(ctx, destination, request)
		if err != nil || response.Status != http.StatusOK {
			return response.Status, nil, err
		}
		if int64(len(response.Body)) > limit {
			return 0, nil, ErrResponseSize
		}
		return response.Status, response.Body, nil
	}, nil
}
