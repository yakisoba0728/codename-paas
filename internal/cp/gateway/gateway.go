// Package gateway implements agent ingress with an insert-only report inbox.
package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

const (
	OperationsPort = 7443
	EnrollmentPort = 7444
	checkInterval  = 15 * time.Second
	checkTimeout   = 5 * time.Second
)

type Peer struct {
	Identity    *agentwire.Hello
	Leaf        []byte
	Fingerprint [32]byte
	ExpiresAt   time.Time
	// Replaces identifies the old certificate only after a successful, approved renewal.
	Replaces [32]byte
}

type Scope struct {
	Installation, Organization, Agent     string
	Session                               string
	EnrollmentGeneration, TrustGeneration uint64
}

type ReceiptInbox interface {
	Insert(context.Context, Scope, []byte) error
}

type Authority interface {
	Authenticate(context.Context, *x509.Certificate) (Peer, error)
	Checkpoint(context.Context, Peer, *agentwire.Hello, uint32, []string) (*agentwire.HelloResult, error)
	Confirm(context.Context, Peer, *agentwire.HelloResult, *agentwire.JournalProof) (agentwire.ObservationMode, error)
	Check(context.Context, Peer, string) error
	Lease(context.Context, Peer, *agentwire.HelloResult, *agentwire.Heartbeat) (*agentwire.SessionLease, error)
	AwaitAck(context.Context, Peer, Scope, uint64) (*agentwire.ReceiptAck, error)
}

type Relay interface {
	Work(context.Context, Scope) <-chan *agentwire.SignedEnvelope
	Observe(context.Context, Scope, *agentwire.Observation) error
}

type Renewal interface {
	Renew(context.Context, Peer, *agentwire.CertificateRenewal) (*agentwire.CertificateResult, error)
}

type Gateway struct {
	Authority     Authority
	Inbox         ReceiptInbox
	Relay         Relay
	Logs          LogAuthority
	LogGrants     func(context.Context, Scope) <-chan *agentwire.DataStreamGrant
	Renewal       Renewal
	Compatibility agentwire.Compatibility
	Actions       map[work.ActionKind]agentwire.ActionRequirement
	mu            sync.Mutex
	active        map[peerScope]*connection
	quarantined   map[peerScope]bool
}

type peerScope struct{ organization, agent string }

func (p Peer) scope() peerScope { return peerScope{p.Identity.OrgId, p.Identity.AgentId} }

type connection struct {
	ctx        context.Context
	peer       Peer
	cancel     context.CancelFunc
	previous   *connection
	logSession string
}

func (g *Gateway) Operations(certificate tls.Certificate, clientCA *x509.CertPool) (*http.Server, error) {
	if clientCA == nil || g.Authority == nil || g.Inbox == nil || g.Relay == nil {
		return nil, errors.New("incomplete gateway configuration")
	}
	path, handler := agentwire.AgentHandlerWithData(g.connect, g.openLogs)
	mux := http.NewServeMux()
	mux.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.ProtoMajor != 2 || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "client authentication required", http.StatusUnauthorized)
			return
		}
		cert := r.TLS.VerifiedChains[0][0]
		if len(cert.URIs) != 1 {
			http.Error(w, "node URI SAN required", http.StatusUnauthorized)
			return
		}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		handler.ServeHTTP(w, r.WithContext(context.WithValue(ctx, peerKey{}, peerTransport{cert, r.Body.Close, http.NewResponseController(w)})))
	}))
	return &http.Server{Addr: net.JoinHostPort("", strconv.Itoa(OperationsPort)), Handler: mux, TLSConfig: agentwire.ServerTLS(certificate, clientCA), ReadHeaderTimeout: 5 * time.Second}, nil
}

type peerKey struct{}
type peerTransport struct {
	cert     *x509.Certificate
	stopRead func() error
	response *http.ResponseController
}

func (g *Gateway) authenticate(ctx context.Context, cert *x509.Certificate) (Peer, error) {
	deadline, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	peer, err := g.Authority.Authenticate(deadline, cert)
	if err != nil || peer.Identity == nil || peer.Fingerprint != sha256.Sum256(cert.Raw) {
		return Peer{}, agentwire.Denied()
	}
	peer.ExpiresAt = cert.NotAfter
	return peer, nil
}

// SameIdentity compares the certificate-bound scope and approved roles.
func SameIdentity(a, b *agentwire.Hello) bool {
	return a.InstallationId == b.InstallationId && a.OrgId == b.OrgId &&
		a.AgentId == b.AgentId && a.TargetId == b.TargetId && a.TargetKind == b.TargetKind &&
		a.TrustGeneration == b.TrustGeneration && a.EnrollmentGeneration == b.EnrollmentGeneration &&
		slices.Equal(slices.Sorted(slices.Values(a.Roles)), slices.Sorted(slices.Values(b.Roles)))
}

func (g *Gateway) reserve(ctx context.Context, peer Peer, cancel context.CancelFunc) (*connection, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active == nil {
		g.active, g.quarantined = make(map[peerScope]*connection), make(map[peerScope]bool)
	}
	key := peer.scope()
	if g.quarantined[key] {
		return nil, agentwire.Denied()
	}
	old := g.active[key]
	current := &connection{ctx: ctx, peer: peer, cancel: cancel}
	if old != nil && old.ctx.Err() == nil {
		if old.previous != nil || peer.Fingerprint == old.peer.Fingerprint ||
			peer.Replaces != old.peer.Fingerprint || !SameIdentity(peer.Identity, old.peer.Identity) {
			g.quarantined[key] = true
			old.cancel()
			if old.previous != nil {
				old.previous.cancel()
			}
			return nil, agentwire.Denied()
		}
		current.previous = old
	}
	g.active[key] = current
	return current, nil
}

func (g *Gateway) release(conn *connection) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := conn.peer.scope()
	if g.active[key] != conn {
		return
	}
	if conn.previous != nil && conn.previous.ctx.Err() == nil {
		g.active[key] = conn.previous
		return
	}
	delete(g.active, key)
}

func (g *Gateway) activate(conn *connection) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if conn.previous != nil {
		conn.previous.cancel()
		conn.previous = nil
	}
}
