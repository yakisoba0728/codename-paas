package agent_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"net/http"
	"testing"

	"github.com/codename-dev/codename/internal/cp/gateway"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type intake struct {
	enroll chan *agentwire.EnrollRequest
	resume chan *agentwire.ReturnRequest
}

func (i intake) Enroll(_ context.Context, req *agentwire.EnrollRequest) (*agentwire.EnrollResponse, error) {
	i.enroll <- req
	return &agentwire.EnrollResponse{Result: &agentv1.EnrollmentResult{
		EnrollmentId: uuid(10), State: agentv1.EnrollmentState_ENROLLMENT_STATE_PENDING,
	}}, nil
}

func (i intake) Return(_ context.Context, req *agentwire.ReturnRequest) (*agentwire.ReturnResponse, error) {
	i.resume <- req
	return &agentwire.ReturnResponse{Output: &agentv1.ReturnResponse_Challenge{
		Challenge: &agentv1.ReturnChallenge{ChallengeId: uuid(11)},
	}}, nil
}

func TestEnrollmentListenerIsPinnedLimitedAndSeparate(t *testing.T) {
	pki := newPKI(t)
	i := intake{make(chan *agentwire.EnrollRequest, 16), make(chan *agentwire.ReturnRequest, 1)}
	events := make(chan gateway.EnrollmentEvent, 16)
	server, err := gateway.Enrollment(pki.server, i, func(_ context.Context, event gateway.EnrollmentEvent) error {
		events <- event
		return nil
	})
	must(t, err)
	address := serve(t, server)
	fingerprint := sha256.Sum256(pki.root.Raw)
	client, err := agentwire.NewEnrollmentClient(address, pki.root, fingerprint)
	must(t, err)
	t.Cleanup(client.CloseIdleConnections)
	if _, err := agentwire.NewEnrollmentClient(address, pki.root, [32]byte{}); err == nil {
		t.Fatal("enrollment accepted a different CA fingerprint")
	}
	req := &agentwire.EnrollRequest{Input: &agentv1.EnrollRequest_Poll{Poll: &agentv1.EnrollmentPoll{EnrollmentId: uuid(10)}}}
	result, err := client.Enroll(t.Context(), req)
	must(t, err)
	if result.Result.GetEnrollmentId() != wait(t, i.enroll).GetPoll().EnrollmentId {
		t.Fatal("enrollment was not forwarded")
	}
	ret := &agentwire.ReturnRequest{Input: &agentv1.ReturnRequest_Identity{Identity: &agentv1.ReturnIdentity{AgentId: uuid(3)}}}
	returned, err := client.Return(t.Context(), ret)
	must(t, err)
	if returned.GetChallenge().GetChallengeId() != uuid(11) || wait(t, i.resume).GetIdentity().GetAgentId() != uuid(3) {
		t.Fatal("return did not pass through the limited listener")
	}
	wrong := newClient(t, address, pki, pki.client).Open(t.Context())
	defer func() { _ = wrong.CloseRequest(); _ = wrong.CloseResponse() }()
	_ = wrong.Send(identity())
	if _, err := wrong.Receive(); err == nil {
		t.Fatal("enrollment listener opened an operations stream")
	}
	for range 9 {
		_, err := client.Enroll(t.Context(), req)
		must(t, err)
	}
	if _, err := client.Enroll(t.Context(), req); err == nil || len(i.enroll) != 9 {
		t.Fatal("rate-limited request entered enrollment authority")
	}
	for range 12 {
		if !wait(t, events).Admitted {
			t.Fatal("request incorrectly rate limited")
		}
	}
	if wait(t, events).Admitted {
		t.Fatal("missing audit entry for rejected attempt")
	}
}

func TestOperationsListenerRequiresClientCertificate(t *testing.T) {
	pki := newPKI(t)
	c := newControl(t, pki)
	g := &gateway.Gateway{Authority: c, Inbox: c, Relay: c}
	server, err := g.Operations(pki.server, pki.roots)
	must(t, err)
	address := serve(t, server)
	roots := pki.roots.Clone()
	httpClient := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true,
	}}
	t.Cleanup(httpClient.CloseIdleConnections)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address+"/", nil)
	must(t, err)
	if response, err := httpClient.Do(req); err == nil {
		_ = response.Body.Close()
		t.Fatal("operations listener accepted a client without a certificate")
	}
}
