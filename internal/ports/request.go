package ports

import "context"

type requestIDKey struct{}

// WithRequestID carries an ID assigned by a trusted entry point across port calls.
func WithRequestID(ctx context.Context, id RequestID) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

// RequestIDFromContext returns the zero ID for work without a request trace.
func RequestIDFromContext(ctx context.Context) RequestID {
	id, _ := ctx.Value(requestIDKey{}).(RequestID)
	return id
}
