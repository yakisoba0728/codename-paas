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
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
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
	remote      netip.Addr
	// Replaces identifies the old certificate when the signer authorizes a renewal handoff.
	Replaces [32]byte
	// RenewalCommitted means the signer already activated this renewal certificate.
	RenewalCommitted    bool
	RenewalOverlapUntil time.Time
}

func (p Peer) pendingRenewal() bool {
	return p.Replaces != ([32]byte{}) && !p.RenewalCommitted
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

type Rotation interface {
	BeginRotation(context.Context, Peer, string, *agentwire.SealingKeyRotationRequest) (*agentwire.SealingKeyChallenge, error)
	FinishRotation(context.Context, Peer, string, *agentwire.SealingKeyRotation) (*agentwire.SealingKeyRotationResult, error)
}

type Gateway struct {
	Authority     Authority
	Inbox         ReceiptInbox
	Relay         Relay
	Logs          LogAuthority
	LogGrants     func(context.Context, Scope) <-chan *agentwire.DataStreamGrant
	Renewal       Renewal
	Rotation      Rotation
	Quarantine    ports.IdentityQuarantineIngress
	Compatibility agentwire.Compatibility
	Actions       map[work.ActionKind]agentwire.ActionRequirement
	// ClusterActions replaces Actions for cluster connector sessions, whose
	// revision work shares action kinds with server agents.
	ClusterActions  map[work.ActionKind]agentwire.ActionRequirement
	mu              sync.Mutex
	active          map[sessionIdentity]*connection
	quarantined     map[ports.IdentityQuarantineRef]ports.IdentityQuarantine
	inventoryLimits inventoryLimits
}

type connection struct {
	workloadReports   inventorySession
	candidateReports  resourceReports
	leaseAcknowledged atomic.Bool
	ctx               context.Context
	peer              Peer
	cancel            context.CancelFunc
	previous          *connection
	logSession        string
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
		handler.ServeHTTP(w, r.WithContext(context.WithValue(ctx, peerKey{}, peerTransport{cert, r.Body.Close, http.NewResponseController(w), connectionAddress(r.RemoteAddr)})))
	}))
	return &http.Server{Addr: net.JoinHostPort("", strconv.Itoa(OperationsPort)), Handler: mux, TLSConfig: agentwire.ServerTLS(certificate, clientCA), ReadHeaderTimeout: 5 * time.Second}, nil
}

type peerKey struct{}
type peerTransport struct {
	cert     *x509.Certificate
	stopRead func() error
	response *http.ResponseController
	remote   netip.Addr
}

func (g *Gateway) authenticate(ctx context.Context, cert *x509.Certificate) (Peer, error) {
	deadline, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	peer, err := g.Authority.Authenticate(deadline, cert)
	if err != nil || peer.Identity == nil || peer.Fingerprint != sha256.Sum256(cert.Raw) {
		return Peer{}, agentwire.Denied()
	}
	peer.ExpiresAt = cert.NotAfter
	return peer, g.checkQuarantine(deadline, peer)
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
		g.active, g.quarantined = make(map[sessionIdentity]*connection), make(map[ports.IdentityQuarantineRef]ports.IdentityQuarantine)
	}
	key := quarantineRef(peer)
	if record, pending := g.quarantined[key]; pending {
		g.recordQuarantine(ctx, key, record)
		return nil, agentwire.Denied()
	}
	bounded, stopCheck := context.WithTimeout(ctx, checkTimeout)
	defer stopCheck()
	if err := g.checkQuarantine(bounded, peer); err != nil {
		return nil, err
	}
	identity := sessionIdentityOf(peer)
	old := g.active[identity]
	if old != nil && old.ctx.Err() != nil {
		old = old.previous
	}
	current := &connection{ctx: ctx, peer: peer, cancel: cancel}
	if old != nil && old.ctx.Err() == nil {
		if err := g.reserveSuccessor(ctx, key, old, current); err != nil {
			return nil, err
		}
	}
	g.active[identity] = current
	return current, nil
}

func (g *Gateway) reserveSuccessor(ctx context.Context, key ports.IdentityQuarantineRef, old, current *connection) error {
	peer := current.peer
	sameIdentity := SameIdentity(peer.Identity, old.peer.Identity)
	sameCertificate := peer.Fingerprint == old.peer.Fingerprint
	withinOverlap := peer.RenewalCommitted && time.Now().Before(peer.RenewalOverlapUntil)
	recovering := withinOverlap && sameCertificate && !old.leaseAcknowledged.Load()
	successor := old.previous == nil && !sameCertificate && peer.Replaces == old.peer.Fingerprint &&
		(!peer.RenewalCommitted || withinOverlap)
	if sameIdentity && successor && !peer.RenewalCommitted {
		current.previous = old
		return nil
	}
	old.cancel()
	if old.previous != nil {
		old.previous.cancel()
	}
	if sameIdentity && (recovering || successor) {
		return nil
	}
	g.recordQuarantine(ctx, key, duplicateIdentity(key, old.peer, peer))
	return agentwire.Denied()
}

func (g *Gateway) release(conn *connection) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := sessionIdentityOf(conn.peer)
	if g.active[key] != conn {
		return
	}
	if conn.previous != nil && conn.previous.ctx.Err() == nil {
		g.active[key] = conn.previous
		return
	}
	delete(g.active, key)
}

func (g *Gateway) commitRenewal(conn *connection) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active[sessionIdentityOf(conn.peer)] != conn {
		return false
	}
	if conn.previous != nil {
		conn.previous.cancel()
		conn.previous = nil
	}
	return true
}
