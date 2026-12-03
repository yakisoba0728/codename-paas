package agentwire

import (
	"connectrpc.com/connect"
	"github.com/codename-dev/codename/internal/workcodec"
	"net/http"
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

// IsDenied reports a refusal that the control plane decided; any other failure leaves the request's fate unknown.
func IsDenied(err error) bool { return connect.CodeOf(err) == connect.CodePermissionDenied }

func connectProtoOnly(mediaType string, handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != mediaType {
			http.Error(w, "Connect protobuf required", http.StatusUnsupportedMediaType)
			return
		}
		handler.ServeHTTP(w, r)
	})
}
