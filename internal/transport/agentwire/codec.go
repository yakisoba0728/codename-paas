package agentwire

import (
	"errors"
	"io"
	"net/http"

	"connectrpc.com/connect"
	"github.com/codename-dev/codename/internal/workcodec"
)

type canonicalProto struct{}

func (canonicalProto) Name() string { return "proto" }
func (canonicalProto) Marshal(value any) ([]byte, error) {
	m, ok := value.(workcodec.Message)
	if !ok {
		return nil, ErrFrame
	}
	return workcodec.Canonical(m)
}

func (canonicalProto) Unmarshal(data []byte, value any) error {
	m, ok := value.(workcodec.Message)
	if !ok {
		return ErrFrame
	}
	return workcodec.Decode(data, m)
}

func Denied() error      { return connect.NewError(connect.CodePermissionDenied, ErrFrame) }
func Unavailable() error { return connect.NewError(connect.CodeUnavailable, ErrFrame) }

// StreamEndCode names how a stream ended with a fixed label that carries no
// runtime data: "eof" for a clean end, otherwise the peer's Connect code
// (for example "permission_denied" or "unavailable"), or "unknown".
func StreamEndCode(err error) string {
	if errors.Is(err, io.EOF) {
		return "eof"
	}
	return connect.CodeOf(err).String()
}

// IsDenied reports a refusal that the control plane decided; any other failure leaves the request's fate unknown.
func IsDenied(err error) bool { return connect.CodeOf(err) == connect.CodePermissionDenied }

// IsUnavailable reports a failure the control plane marked as temporary: it
// decided nothing, and the caller may try again.
func IsUnavailable(err error) bool { return connect.CodeOf(err) == connect.CodeUnavailable }

func connectProtoOnly(mediaType string, handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != mediaType {
			http.Error(w, "Connect protobuf required", http.StatusUnsupportedMediaType)
			return
		}
		handler.ServeHTTP(w, r)
	})
}
