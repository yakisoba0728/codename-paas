package agentwire

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/workcodec"
)

const testID = "00000000-0000-4000-8000-000000000001"

func server(t *testing.T, h http.Handler) (*httptest.Server, *x509.Certificate, [32]byte) {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	cert := s.Certificate()
	return s, cert, sha256.Sum256(cert.Raw)
}

func TestWireTLSAndFrames(t *testing.T) {
	_, handler := AgentHandler(func(_ context.Context, s AgentReceiver) error {
		m, err := s.Receive()
		if err != nil {
			return err
		}
		h, ok := m.(*Hello)
		if !ok {
			return Denied()
		}
		return s.Send(&HelloResult{AgentId: h.AgentId})
	})
	s, root, pin := server(t, handler)
	cfg := ServerTLS(s.TLS.Certificates[0], x509.NewCertPool())
	if cfg.MinVersion != tls.VersionTLS13 || cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("missing mTLS defaults")
	}
	cl, err := NewClient(s.URL, root, pin, s.TLS.Certificates[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cl.CloseIdleConnections)
	stream := cl.Open(t.Context())
	defer func() { _ = stream.CloseRequest(); _ = stream.CloseResponse() }()
	if err := stream.Send(&Hello{AgentId: testID}); err != nil {
		t.Fatal(err)
	}
	reply, err := stream.Receive()
	if err != nil || reply.(*HelloResult).AgentId != testID {
		t.Fatalf("invalid reply %v: %v", reply, err)
	}
	if _, err := stream.Receive(); err == nil {
		t.Fatal("stream remained open after handler completed")
	}
	if _, err := NewClient(s.URL, root, pin, tls.Certificate{}); !errors.Is(err, ErrTLS) {
		t.Fatal(err)
	}
	if _, err := NewClient("http://localhost", root, pin, s.TLS.Certificates[0]); !errors.Is(err, ErrTLS) {
		t.Fatal(err)
	}
}

type localIntake struct{ deny bool }

func (i localIntake) Enroll(context.Context, *EnrollRequest) (*EnrollResponse, error) {
	if i.deny {
		return nil, ErrFrame
	}
	return &EnrollResponse{Result: &agentv1.EnrollmentResult{EnrollmentId: testID}}, nil
}
func (localIntake) Return(context.Context, *ReturnRequest) (*ReturnResponse, error) {
	return &ReturnResponse{Output: &agentv1.ReturnResponse_Result{Result: &agentv1.EnrollmentResult{EnrollmentId: testID}}}, nil
}

func TestEnrollmentProtocol(t *testing.T) {
	for _, deny := range []bool{false, true} {
		i := localIntake{deny: deny}
		path, handler := EnrollmentHandler(i)
		s, root, pin := server(t, handler)
		c, err := NewEnrollmentClient(s.URL, root, pin)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.CloseIdleConnections)
		result, err := c.Enroll(t.Context(), &EnrollRequest{})
		if (err != nil) != deny || (!deny && result.GetResult().GetEnrollmentId() != testID) {
			t.Fatalf("unexpected enrollment reply %v: %v", result, err)
		}
		ret, err := c.Return(t.Context(), &ReturnRequest{})
		if err != nil || ret.GetResult().GetEnrollmentId() != testID {
			t.Fatalf("unexpected return reply %v: %v", ret, err)
		}
		if _, err := NewEnrollmentClient(s.URL, root, [32]byte{}); !errors.Is(err, ErrTLS) {
			t.Fatal(err)
		}
		if _, err := NewEnrollmentClient(s.URL+"?query=ignored", root, pin); !errors.Is(err, ErrTLS) {
			t.Fatal(err)
		}
		if _, err := c.Return(t.Context(), nil); err == nil {
			t.Fatal("unsupported request accepted")
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path+"Enroll", nil)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != http.StatusUnsupportedMediaType {
			t.Fatal("noncanonical protocol allowed")
		}
	}
}

func TestCodecRejectsAlternateRepresentations(t *testing.T) {
	codec := canonicalProto{}
	if _, err := codec.Marshal("wrong type"); !errors.Is(err, ErrFrame) {
		t.Fatal(err)
	}
	if err := codec.Unmarshal(nil, "wrong type"); !errors.Is(err, ErrFrame) {
		t.Fatal(err)
	}
	if err := codec.Unmarshal([]byte{0x08, 0x01, 0x08, 0x02}, new(Hello)); !errors.Is(err, workcodec.ErrNonCanonical) {
		t.Fatalf("duplicate scalar: %v", err)
	}
	if _, err := unwrap(new(agentv1.AgentMessage)); !errors.Is(err, ErrFrame) {
		t.Fatal(err)
	}
	if err := wrap(new(agentv1.AgentMessage), new(HelloResult)); !errors.Is(err, ErrFrame) {
		t.Fatal(err)
	}
	if err := wrap(new(agentv1.AgentMessage), nil); !errors.Is(err, ErrFrame) {
		t.Fatal(err)
	}
	w := new(SignedEnvelope)
	if _, err := EnvelopeAction(w); err == nil {
		t.Fatal("empty work accepted")
	}
	body, err := Encode(&Hello{AgentId: testID})
	if err != nil {
		t.Fatal(err)
	}
	if err := Decode(body, new(Hello)); err != nil {
		t.Fatal(err)
	}
	if Unavailable() == nil {
		t.Fatal("missing transport status")
	}
}

func TestLogDataStreamRoundTrip(t *testing.T) {
	_, handler := AgentHandlerWithData(nil, func(_ context.Context, stream AgentReceiver) error {
		first, err := stream.Receive()
		if err != nil {
			return err
		}
		hello, ok := first.(*DataStreamHello)
		if !ok || hello.SessionId != testID {
			return ErrFrame
		}
		frame, err := stream.Receive()
		if err != nil {
			return err
		}
		page, ok := frame.(*LogGap)
		if !ok || page.SpoolEpoch != hello.Cursor.SpoolEpoch || page.StartOffset != hello.Cursor.NextOffset {
			return ErrFrame
		}
		return stream.Send(&LogAck{Cursor: &SpoolCursor{SpoolEpoch: page.SpoolEpoch, NextOffset: page.EndOffset}})
	})
	s, root, pin := server(t, handler)
	client, err := NewClient(s.URL, root, pin, s.TLS.Certificates[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	stream := client.OpenData(t.Context())
	defer func() { _ = stream.CloseRequest(); _ = stream.CloseResponse() }()
	if err := stream.Send(&DataStreamHello{SessionId: testID, Cursor: &SpoolCursor{SpoolEpoch: testID}}); err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&LogGap{SpoolEpoch: testID, EndOffset: 4, Reason: LogCapacity}); err != nil {
		t.Fatal(err)
	}
	frame, err := stream.Receive()
	ack, ok := frame.(*LogAck)
	if err != nil || !ok || ack.Cursor.NextOffset != 4 {
		t.Fatalf("unexpected log acknowledgement: %v, %v", frame, err)
	}
}
