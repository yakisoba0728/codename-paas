package egress

import "context"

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
