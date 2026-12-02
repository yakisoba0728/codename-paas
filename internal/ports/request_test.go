package ports

import (
	"context"
	"testing"
)

func TestRequestIDFromContext(t *testing.T) {
	ctx := t.Context()
	if got := RequestIDFromContext(ctx); got != (RequestID{}) {
		t.Fatalf("unexpected trace for work without a request: %v", got)
	}
	parentID := RequestID{1}
	requestID := RequestID{2}
	parent := WithRequestID(ctx, parentID)
	request := context.WithoutCancel(WithRequestID(parent, requestID))
	if RequestIDFromContext(request) != requestID || RequestIDFromContext(parent) != parentID {
		t.Fatal("request traces are not isolated")
	}
}
