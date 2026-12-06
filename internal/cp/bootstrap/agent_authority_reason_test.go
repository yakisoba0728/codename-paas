package bootstrap

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// R4: a signer failure that is not a refusal is logged by a fixed label,
// never by the raw error.
func TestAuthorityFailureReasonIsAFixedLabel(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("lock: %w", context.Canceled), "canceled"},
		{fmt.Errorf("query: %w", context.DeadlineExceeded), "deadline"},
		{cpipc.ErrUnavailable, "unavailable"},
		{errors.New("pq: password=secret"), "store"},
	} {
		if got := authorityFailureReason(c.err); got != c.want {
			t.Errorf("authorityFailureReason(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

// A check the signer refuses itself with cpipc.ErrDenied, such as an expired
// certificate, is a refusal: it is answered as denied and not logged as a
// store failure without a decision (final reverify, low).
func TestSignerRefusalIsNotAStoreFailure(t *testing.T) {
	for _, err := range []error{cpipc.ErrDenied, fmt.Errorf("renewal: %w", cpipc.ErrDenied)} {
		if !signerRefusal(err) {
			t.Errorf("signerRefusal(%v) = false; a direct refusal would be logged as reason=%s", err, authorityFailureReason(err))
		}
	}
	for _, err := range []error{cpipc.ErrUnavailable, context.Canceled, errors.New("pq: connection reset")} {
		if signerRefusal(err) {
			t.Errorf("signerRefusal(%v) = true for a failure without a decision", err)
		}
	}
}

// An enrollment the signer refuses crosses the IPC as a refusal, and one
// that reached no decision crosses as unavailable, so the enrollment port
// answers them apart (final reverify follow-up).
func TestEnrollmentEndCrossesTheIPCByDecision(t *testing.T) {
	store := errors.New("pq: connection reset")
	if err := enrollmentEnd(trust.ErrDenied); !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("a signer refusal crossed as %v", err)
	}
	if err := enrollmentEnd(store); errors.Is(err, cpipc.ErrDenied) || !errors.Is(err, store) {
		t.Fatalf("a store failure crossed as %v", err)
	}
	if enrollmentEnd(nil) != nil {
		t.Fatal("a successful enrollment failed")
	}
}

// The gateway role's authentication keeps a signer refusal as
// permission_denied and returns a failure without a decision as it came, so
// the gateway asks again and ends the stream as unavailable. The signer sends
// an unknown node as a refusal.
func TestGatewayRoleAuthenticationTellsRefusalsApart(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("leaf")}
	for _, c := range []struct {
		err    error
		denied bool
	}{
		{cpipc.ErrDenied, true},
		{cpipc.ErrUnavailable, false},
		{context.DeadlineExceeded, false},
	} {
		client := gatewaySessionClient{func(context.Context, cpipc.GatewaySessionRequest) (cpipc.GatewaySessionResult, error) {
			return cpipc.GatewaySessionResult{}, c.err
		}}
		_, err := client.Authenticate(t.Context(), cert)
		if agentwire.IsDenied(err) != c.denied || err == nil {
			t.Errorf("authentication failing with %v returned %v", c.err, err)
		}
	}
	for _, err := range []error{postgres.ErrNotFound, trust.ErrDenied, errcode.AGENT003} {
		if !errors.Is(gatewaySignerError(err), cpipc.ErrDenied) {
			t.Errorf("the gateway signer sent the refusal %v without a decision", err)
		}
	}
	if store := errors.New("pq: connection reset"); errors.Is(gatewaySignerError(store), cpipc.ErrDenied) {
		t.Error("the gateway signer sent a store failure as a refusal")
	}
}
