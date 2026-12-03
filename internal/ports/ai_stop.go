package ports

import "context"

type aiStopRequest struct{}

func WithAIStopRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, aiStopRequest{}, true)
}

func IsAIStopRequest(ctx context.Context) bool {
	request, _ := ctx.Value(aiStopRequest{}).(bool)
	return request
}
