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

func (p Peer) RemoteAddress() netip.Addr { return p.remote }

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
	CheckActiveSession(context.Context, Peer, string) error
	CloseSession(context.Context, Peer, string) error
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
	inventoryLimits inventoryLimits
}

type connection struct {
	workloadReports  resourceReports
	candidateReports resourceReports
	ctx              context.Context
	peer             Peer
	cancel           context.CancelFunc
	// request is the agent's request context: it ends when the agent leaves.
	request    context.Context
	logSession string
	// failure is the labelled check failure that canceled the connection.
	failure sessionFailure
	closing sync.Once
	closeBy time.Time
}

// closeDeadline is the one deadline of the signer calls the gateway makes as
// a session ends, fixed by the first of them: a renewal candidate's replay
// clear and the session close share closeTimeout, which the frame bounds
// leave for them, instead of taking it one after the other.
func (c *connection) closeDeadline() time.Time {
	if c == nil {
		return time.Now().Add(closeTimeout)
	}
	c.closing.Do(func() { c.closeBy = time.Now().Add(closeTimeout) })
	return c.closeBy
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

// authenticate binds the client certificate to the signer's identity. A
// refusal, or an answer that does not match the certificate, ends the stream
// as permission_denied; a call that reaches no decision is asked again within
// the deadline and then ends it as unavailable, so a node that reconnects
// while the signer is still down keeps its backoff instead of stopping.
func (g *Gateway) authenticate(ctx context.Context, cert *x509.Certificate) (Peer, error) {
	deadline, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	var peer Peer
	err := retryCheck(deadline, reasonAuthorityUnavailable, func(ctx context.Context) error {
		var err error
		peer, err = g.Authority.Authenticate(ctx, cert)
		if err != nil && deniedByAuthority(err) {
			return ended(reasonAuthorityDenied, agentwire.Denied())
		}
		return err
	})
	if err != nil {
		return Peer{}, err
	}
	if peer.Identity == nil || peer.Fingerprint != sha256.Sum256(cert.Raw) {
		return Peer{}, ended(reasonAuthorityDenied, agentwire.Denied())
	}
	peer.ExpiresAt = cert.NotAfter
	if time.Now().After(peer.ExpiresAt) {
		return Peer{}, ended(reasonCertExpired, agentwire.Denied())
	}
	if err := g.checkQuarantine(deadline, peer); err != nil {
		return Peer{}, err
	}
	return peer, nil
}

// SameIdentity compares the certificate-bound scope and approved roles.
func SameIdentity(a, b *agentwire.Hello) bool {
	return a.InstallationId == b.InstallationId && a.OrgId == b.OrgId &&
		a.AgentId == b.AgentId && a.TargetId == b.TargetId && a.TargetKind == b.TargetKind &&
		a.TrustGeneration == b.TrustGeneration && a.EnrollmentGeneration == b.EnrollmentGeneration &&
		slices.Equal(slices.Sorted(slices.Values(a.Roles)), slices.Sorted(slices.Values(b.Roles)))
}

// promote replaces the local transport only after signer authority is established.
func (g *Gateway) promote(ctx context.Context, conn *connection, session string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	bounded, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	if err := g.Authority.CheckActiveSession(bounded, conn.peer, session); err != nil {
		return authorityEnd(err)
	}
	if g.active == nil {
		g.active = make(map[sessionIdentity]*connection)
	}
	key := sessionIdentityOf(conn.peer)
	if old := g.active[key]; old != nil && old != conn {
		old.failure.record(ended(reasonSuperseded, agentwire.Denied()))
		old.cancel()
	}
	g.active[key] = conn
	return nil
}

func (g *Gateway) finishConnection(ctx context.Context, conn *connection, session string) {
	g.release(conn)
	bounded, cancel := context.WithDeadline(context.WithoutCancel(ctx), conn.closeDeadline())
	defer cancel()
	_ = g.Authority.CloseSession(bounded, conn.peer, session)
}

func (g *Gateway) release(conn *connection) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := sessionIdentityOf(conn.peer)
	if g.active[key] != conn {
		return
	}
	delete(g.active, key)
}
