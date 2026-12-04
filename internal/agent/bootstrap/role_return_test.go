package bootstrap

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/agent/secretfiles"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

const (
	returnChallengeID = "00000000-0000-4000-8000-0000000000c2"
	// The provisioned sealing key of the builder and edge fixtures is the scalar 0x00..0x1f.
	provisionedSealingKey    = "AGE-SECRET-KEY-1QQQSYQCYQ5RQWZQFPG9SCRGWPUGPZYSNZS23V9CCRYDPK8QARC0SWRYDWG"
	provisionedSealingPublic = "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f"
)

// TestExpiredClusterConnectorReturnsWithItsEnrolledIdentity ends the dead end of an expired cluster
// connector (A20, B3-05): with the agent ID and identity key that its enrollment file recorded, it
// proves its return, waits while the request is unapproved, and once a person approved it speaks
// for the next enrollment generation with the returned certificate. A restart keeps the return.
func TestExpiredClusterConnectorReturnsWithItsEnrolledIdentity(t *testing.T) {
	t.Setenv(sessionConfigEnv, "")
	t.Setenv(edgeSessionConfigEnv, "")
	agent := enrollID(enrollRequest)
	f := newReturnFixture(t, agent)
	raw, err := json.Marshal(sessionConfig{
		Role: clusterConnector, Identity: f.path("node.key"), Certificate: f.path("node.pem"), CA: f.path("ca.pem"),
		CAFingerprint: f.fingerprint, Journal: f.path("journal.db"), InstallationID: enrollID(enrollInstallation),
		OrganizationID: enrollID(enrollOrganization), AgentID: agent, TargetID: enrollID(enrollTarget), EnrollmentGeneration: 1,
		TrustGeneration: 1, SigningKeyID: "work-test", SigningPublicKey: hex.EncodeToString(f.signing),
		EnrollmentAddress: f.address, ReturnDirectory: f.path("state"),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.write(filepath.Join("state", "session.json"), raw, 0o600)
	registration := runtimeRegistration{Role: clusterConnector, Runtime: "kubernetes", InstallationID: enrollID(enrollInstallation),
		TargetID: enrollID(enrollTarget), EnrollmentFile: f.path(filepath.Join("state", "session.json"))}
	if err := registration.loadEnrollment(); err != nil {
		t.Fatal(err)
	}
	config := RuntimeConfig{Role: work.RoleClusterConnector, Installation: registration.InstallationID, JournalPath: registration.JournalPath,
		Target:     work.TargetRef{Kind: work.RuntimeKubernetes, TargetID: registration.TargetID, AgentID: registration.AgentID},
		Kubernetes: &KubernetesRuntimeConfig{}}
	components, err := registration.Session.bind(t.Context(), config, RuntimeComponents{Executor: struct{ runtime.RuntimeExecutor }{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = components.Close() })
	current := f.approvedReturn(components.session)
	f.requireReturned(current, 2)
	if hello := current.runner.Identity; hello.GetTargetKind() != workcodec.ClusterTarget ||
		!slices.Equal(hello.GetRoles(), []workcodec.AgentRole{workcodec.ClusterConnector}) {
		t.Fatalf("the returned connector speaks as %v %v", hello.GetTargetKind(), hello.GetRoles())
	}

	// A restart binds the committed return without proving it again.
	restarted, err := registration.Session.bind(t.Context(), config,
		RuntimeComponents{Executor: struct{ runtime.RuntimeExecutor }{}, Journal: components.Journal})
	if err != nil {
		t.Fatal(err)
	}
	session, release, err := restarted.session.returned(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	release()
	f.requireReturned(session, 2)
	if session != restarted.session || f.authority.proofCount() != 2 {
		t.Fatalf("the restarted connector proved its return again: %d proofs", f.authority.proofCount())
	}
}

// TestExpiredBuilderReturnsToTheSealingKeyItRegistered keeps an expired builder recoverable: once a
// person approved its return, the builder session speaks for the next enrollment generation, and its
// vault takes only the build material that the CP seals to the key that the return registered, at
// that generation; the key that the builder was provisioned with no longer opens it (D-069).
func TestExpiredBuilderReturnsToTheSealingKeyItRegistered(t *testing.T) {
	agent := enrollID("00000000-0000-4000-8000-0000000000b1")
	f := newReturnFixture(t, agent)
	f.write("sealing.key", []byte(provisionedSealingKey), 0o600)
	config := RuntimeConfig{Role: work.RoleBuilder, Installation: enrollID(enrollInstallation), DockerSocket: "/fixture.sock",
		JournalPath: f.path("journal.db"), Target: work.TargetRef{Kind: work.RuntimeDocker, TargetID: enrollID(enrollTarget), AgentID: agent},
		Builder: &BuilderRuntimeConfig{SealingKeyFile: f.path("sealing.key"), SealingPublicKey: provisionedSealingPublic}}
	components, err := f.runtimeSession().bind(t.Context(), config, RuntimeComponents{Executor: builderWork{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = components.Close() })
	current := f.approvedReturn(components.session)
	f.requireReturned(current, 2)
	if hello := current.runner.Identity; !slices.Equal(hello.GetRoles(), []workcodec.AgentRole{workcodec.BuilderRole}) ||
		current.reports.executor != nil {
		t.Fatalf("the returned builder speaks as %v", hello.GetRoles())
	}
	returned := current.runner.Executor.(executor.Executor).Runtime.(builderWork).vault
	provisioned := components.Executor.(builderWork).vault
	public, err := hex.DecodeString(provisionedSealingPublic)
	if err != nil {
		t.Fatal(err)
	}
	previous, registered := work.Digest(sha256.Sum256(public)), f.authority.registered()
	if !bindsBuildMaterial(t, returned.node, agent, 2, registered) || bindsBuildMaterial(t, returned.node, agent, 1, registered) ||
		bindsBuildMaterial(t, returned.node, agent, 2, previous) || !bindsBuildMaterial(t, provisioned.node, agent, 1, previous) {
		t.Fatal("the returned builder does not take build material sealed to its returned key alone")
	}
}

// TestExpiredEdgeReturnsToTheSealingKeyItRegistered keeps an expired edge recoverable through its
// session file: it proves its return, waits while the request is unapproved, and once a person
// approved it binds a session of the next enrollment generation whose tunnel connector opens tokens
// with the sealing key that the return registered. The binding stays while the credentials do.
func TestExpiredEdgeReturnsToTheSealingKeyItRegistered(t *testing.T) {
	agent := enrollID("00000000-0000-4000-8000-0000000000e1")
	f := newReturnFixture(t, agent)
	registration := edgeSessionRegistration{Installation: enrollID(enrollInstallation), Organization: enrollID(enrollOrganization),
		Agent: agent, Target: enrollID(enrollTarget), Enrollment: 1, Trust: 1, Version: workcodec.EdgeRouteRequirement().Version,
		Certificate: f.path("node.pem"), PrivateKey: f.path("node.key"), CABundle: f.path("ca.pem"), CAFingerprint: f.fingerprint,
		NodeKeyID: "node-test", WorkKeyID: "work-test", WorkKey: hex.EncodeToString(f.signing),
		EnrollmentAddress: f.address, ReturnDirectory: f.path("state")}
	incomplete := registration
	incomplete.EnrollmentAddress = ""
	if !registration.valid() || incomplete.valid() {
		t.Fatal("an edge return needs both its enrollment address and its return directory")
	}
	f.write("sealing.key", []byte(provisionedSealingKey), 0o600)
	provisioned := connectorKeyFor(t, nil)
	components := RuntimeComponents{connector: &edgeConnector{installation: registration.Installation, group: work.ID{10},
		provisioned: sealingKeyFile{file: f.path("sealing.key"), public: provisionedSealingPublic},
		target:      work.TargetRef{Kind: work.RuntimeDocker, TargetID: registration.Target, AgentID: agent}}}
	if _, err := registration.bind(t.Context(), f.address, components, nil); !errors.Is(err, errReturnPending) {
		t.Fatalf("an unapproved return bound a session: %v", err)
	}
	f.authority.approve()
	bound, err := registration.bind(t.Context(), f.address, components, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer bound.close()
	hello := bound.session.Identity
	if bound.generation != 2 || hello.GetEnrollmentGeneration() != 2 || hello.GetAgentId() != agent.String() ||
		!slices.Equal(hello.GetRoles(), []workcodec.AgentRole{workcodec.EdgeRole}) {
		t.Fatalf("the returned edge speaks as %d %v", hello.GetEnrollmentGeneration(), hello.GetRoles())
	}
	var committed returnedCredential
	if found, err := readReturnState(f.path(filepath.Join("state", "current.json")), &committed); !found || err != nil {
		t.Fatalf("the return was not committed: %v", err)
	}
	seal, err := ecdh.X25519().NewPrivateKey(committed.SealingKey)
	if err != nil || work.Digest(sha256.Sum256(seal.PublicKey().Bytes())) != f.authority.registered() {
		t.Fatalf("the committed sealing key is not the registered one: %v", err)
	}
	connector := bound.session.Executor.(executor.Executor).Runtime.(edgeConnectorRuntime).connector
	if !reflect.DeepEqual(connector.key, connectorKeyFor(t, committed.SealingKey)) || reflect.DeepEqual(connector.key, provisioned) {
		t.Fatal("the returned edge does not open tunnel tokens with its returned key")
	}
	again, err := registration.bind(t.Context(), f.address, components, bound)
	if err != nil || again != bound || f.authority.proofCount() != 2 {
		t.Fatalf("the edge bound its unchanged credentials again: %v", err)
	}
}

// TestExpiredEdgeRuntimeSessionReturnsToTheSealingKeyItRegistered returns an edge that runs its
// session from the runtime registration: the session of the approved return speaks for the next
// enrollment generation, and its tunnel connector opens tokens with the returned sealing key.
func TestExpiredEdgeRuntimeSessionReturnsToTheSealingKeyItRegistered(t *testing.T) {
	agent := enrollID("00000000-0000-4000-8000-0000000000e2")
	f := newReturnFixture(t, agent)
	target := work.TargetRef{Kind: work.RuntimeDocker, TargetID: enrollID(enrollTarget), AgentID: agent}
	config := RuntimeConfig{Role: work.RoleEdge, Installation: enrollID(enrollInstallation), JournalPath: f.path("journal.db"), Target: target,
		Edge: &EdgeRuntimeConfig{Peers: []netip.AddrPort{netip.MustParseAddrPort("10.0.0.2:8080")}}}
	f.write("sealing.key", []byte(provisionedSealingKey), 0o600)
	provisioned := connectorKeyFor(t, nil)
	components, err := f.runtimeSession().bind(t.Context(), config, RuntimeComponents{Executor: struct{ runtime.RuntimeExecutor }{},
		connector: &edgeConnector{installation: config.Installation, group: work.ID{10}, target: target,
			provisioned: sealingKeyFile{file: f.path("sealing.key"), public: provisionedSealingPublic}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = components.Close() })
	current := f.approvedReturn(components.session)
	f.requireReturned(current, 2)
	var committed returnedCredential
	if found, err := readReturnState(f.path(filepath.Join("state", "current.json")), &committed); !found || err != nil {
		t.Fatalf("the return was not committed: %v", err)
	}
	connector := current.runner.Executor.(executor.Executor).Runtime.(edgeConnectorRuntime).connector
	if !slices.Equal(current.runner.Identity.GetRoles(), []workcodec.AgentRole{workcodec.EdgeRole}) ||
		!reflect.DeepEqual(connector.key, connectorKeyFor(t, committed.SealingKey)) || reflect.DeepEqual(connector.key, provisioned) {
		t.Fatal("the returned edge does not open tunnel tokens with its returned key")
	}
}

// returnFixture is a node whose certificate expired, with the enrollment listener of its CP.
type returnFixture struct {
	t           *testing.T
	dir         string
	authority   *returnAuthority
	address     string
	fingerprint string
	signing     ed25519.PublicKey
}

func newReturnFixture(t *testing.T, agent work.ID) *returnFixture {
	t.Helper()
	root, rootKey := enrollRoot(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signing, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &returnFixture{t: t, dir: t.TempDir(), signing: signing,
		authority: &returnAuthority{root: root, rootKey: rootKey, identity: public, agent: agent, generation: 1}}
	if err := os.Chmod(f.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f.address = serveReturnIntake(t, root, rootKey, f.authority)
	digest := sha256.Sum256(root.Raw)
	f.fingerprint = hex.EncodeToString(digest[:])
	f.write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0o644)
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	f.write("node.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0o600)
	// The certificate file holds the chain up to the pinned root, as enrollment writes it.
	expired := f.authority.leaf(1, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Minute))
	f.authority.previous = sha256.Sum256(expired)
	f.write("node.pem", append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: expired}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})...), 0o600)
	if err := os.Mkdir(f.path("state"), 0o700); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *returnFixture) path(name string) string { return filepath.Join(f.dir, name) }

func (f *returnFixture) write(name string, body []byte, mode os.FileMode) {
	f.t.Helper()
	if err := os.WriteFile(f.path(name), body, mode); err != nil {
		f.t.Fatal(err)
	}
}

// runtimeSession is the provisioned runtime session of the node with its return configured.
func (f *returnFixture) runtimeSession() runtimeSessionConfig {
	return runtimeSessionConfig{Organization: enrollID(enrollOrganization), EnrollmentGeneration: 1, TrustGeneration: 1,
		CertificateFile: f.path("node.pem"), KeyFile: f.path("node.key"), RootFile: f.path("ca.pem"), RootFingerprint: f.fingerprint,
		CPKeyID: "work-test", CPPublicKey: hex.EncodeToString(f.signing), KeyID: "node-test", Version: "0.1.0",
		EnrollmentAddress: f.address, ReturnDirectory: f.path("state")}
}

// approvedReturn proves the return of the bound session's node, which stays pending until a
// person approves it, and returns the session that the approved return binds.
func (f *returnFixture) approvedReturn(bound *configuredSession) *configuredSession {
	f.t.Helper()
	if bound.returning == nil {
		f.t.Fatal("the session cannot prove the return of its expired certificate")
	}
	if _, err := bound.returning.credentials(f.t.Context()); !errors.Is(err, errReturnPending) {
		f.t.Fatalf("an unapproved return issued credentials: %v", err)
	}
	if _, err := os.Stat(f.path(filepath.Join("state", "return-request.json"))); err != nil {
		f.t.Fatalf("the node staged no return request for a person to approve: %v", err)
	}
	f.authority.approve()
	current, release, err := bound.returned(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(release)
	if current == bound {
		f.t.Fatal("the approved return left the expired session bound")
	}
	return current
}

// requireReturned checks that the session speaks for the node's next enrollment generation with the
// certificate that the return issued for the identity key the node kept.
func (f *returnFixture) requireReturned(current *configuredSession, generation uint64) {
	f.t.Helper()
	hello, leaf := current.runner.Identity, current.pins.identity.Leaf
	uri := fmt.Sprintf("urn:codename:node:%s:%s:%s:%s:%d:1", enrollInstallation, enrollOrganization, f.authority.agent, enrollTarget, generation)
	if hello.GetEnrollmentGeneration() != generation || hello.GetAgentId() != f.authority.agent.String() || leaf == nil ||
		len(leaf.URIs) != 1 || leaf.URIs[0].String() != uri || !time.Now().Before(leaf.NotAfter) || !f.authority.identity.Equal(leaf.PublicKey) {
		f.t.Fatalf("the returned session speaks as generation %d with %v", hello.GetEnrollmentGeneration(), leaf)
	}
}

// returnAuthority stands in for the CP's RETURN intake on the enrollment listener. It challenges the
// node whose certificate expired and, once a person approved the recorded request, issues the next
// enrollment generation for the identity key that the node kept and registers the sealing key that
// the node proved (D-028 5항, D-069).
type returnAuthority struct {
	mu         sync.Mutex
	root       *x509.Certificate
	rootKey    ed25519.PrivateKey
	identity   ed25519.PublicKey
	agent      work.ID
	generation uint64
	previous   [32]byte
	approved   bool
	proofs     int
	ephemeral  *ecdh.PrivateKey
	challenge  *agentwire.ReturnChallenge
	delivery   []byte
}

func (a *returnAuthority) Enroll(context.Context, *agentwire.EnrollRequest) (*agentwire.EnrollResponse, error) {
	return nil, errors.New("unexpected enrollment")
}

func (a *returnAuthority) Return(_ context.Context, request *agentwire.ReturnRequest) (*agentwire.ReturnResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if proof := request.GetProof(); proof != nil {
		return a.prove(proof)
	}
	if !a.names(request.GetIdentity()) {
		return nil, errors.New("denied")
	}
	var err error
	if a.ephemeral, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	a.challenge = &agentwire.ReturnChallenge{ChallengeId: returnChallengeID, Nonce: nonce,
		ExpiresAt:                 agentwire.Timestamp(time.Now().Add(time.Minute).UTC().Truncate(time.Second)),
		SealingEphemeralPublicKey: a.ephemeral.PublicKey().Bytes()}
	return &agentwire.ReturnResponse{Output: &agentwire.ReturnResponseChallenge{Challenge: a.challenge}}, nil
}

// names reports whether a return names the node's agent, its expired certificate and its generations.
func (a *returnAuthority) names(identity *agentwire.ReturnIdentity) bool {
	return identity.GetInstallationId() == enrollInstallation && identity.GetOrgId() == enrollOrganization &&
		identity.GetAgentId() == a.agent.String() && bytes.Equal(identity.GetPreviousFingerprint(), a.previous[:]) &&
		identity.GetEnrollmentGeneration() == a.generation && identity.GetTrustGeneration() == 1
}

func (a *returnAuthority) prove(proof *agentwire.ReturnProof) (*agentwire.ReturnResponse, error) {
	a.proofs++
	csr, err := x509.ParseCertificateRequest(proof.GetCsrDer())
	if a.challenge == nil || !a.names(proof.GetIdentity()) || proof.GetChallengeId() != a.challenge.ChallengeId ||
		len(proof.GetDeliveryPublicKey()) != 32 || err != nil || csr.CheckSignature() != nil || !a.identity.Equal(csr.PublicKey) {
		return nil, errors.New("denied")
	}
	keyID := sha256.Sum256(proof.DeliveryPublicKey)
	body, err := workcodec.SealBindingSigningInput(workcodec.SealBinding{
		Mode: workcodec.SealReturn, InstallationID: enrollID(enrollInstallation), OrganizationID: enrollID(enrollOrganization),
		TargetID: enrollID(enrollTarget), AgentID: a.agent, EnrollmentGeneration: work.Generation(a.generation), TrustGeneration: 1,
		IdentityKeyDigest: sha256.Sum256(a.identity), DeliveryKeyID: keyID, DeliveryPublicKey: [32]byte(proof.DeliveryPublicKey),
		Challenge: workcodec.SealChallenge{ID: enrollID(a.challenge.ChallengeId), Nonce: [32]byte(a.challenge.Nonce),
			ExpiresAt: a.challenge.ExpiresAt.AsTime(), EphemeralPublicKey: [32]byte(a.challenge.SealingEphemeralPublicKey)},
	})
	if err != nil {
		return nil, err
	}
	public, err := ecdh.X25519().NewPublicKey(proof.DeliveryPublicKey)
	if err != nil {
		return nil, err
	}
	shared, err := a.ephemeral.ECDH(public)
	if err != nil {
		return nil, err
	}
	material, err := hkdf.Key(sha256.New, shared, a.challenge.Nonce, "codename.agent.v1/sealing-key-pop/1", 32)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(body)
	mac := hmac.New(sha256.New, material)
	_, _ = mac.Write(hash[:])
	if !bytes.Equal(proof.DeliveryKeyId, keyID[:]) || !hmac.Equal(mac.Sum(nil), proof.DeliveryKeyProof) ||
		!ed25519.Verify(a.identity, body, proof.DeliveryIdentitySignature) {
		return nil, errors.New("denied")
	}
	if !a.approved {
		// The CP records the request; a person has not approved it yet.
		return nil, errors.New("return request recorded")
	}
	a.delivery = bytes.Clone(proof.DeliveryPublicKey)
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	return &agentwire.ReturnResponse{Output: &agentwire.ReturnResponseResult{Result: &agentwire.EnrollmentResult{
		State: agentwire.EnrollmentIssued, AgentId: a.agent.String(), EnrollmentGeneration: a.generation + 1, TrustGeneration: 1,
		DeliveryKeyId: keyID[:], CertificateExpiresAt: agentwire.Timestamp(expires),
		CertificateChainDer: [][]byte{a.leaf(a.generation+1, time.Now().Add(-time.Minute), expires), a.root.Raw},
	}}}, nil
}

func (a *returnAuthority) leaf(generation uint64, from, until time.Time) []byte {
	uri, err := url.Parse(fmt.Sprintf("urn:codename:node:%s:%s:%s:%s:%d:1", enrollInstallation, enrollOrganization, a.agent, enrollTarget, generation))
	if err != nil {
		panic(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: from, NotAfter: until, URIs: []*url.URL{uri},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, a.root, a.identity, a.rootKey)
	if err != nil {
		panic(err)
	}
	return der
}

func (a *returnAuthority) approve() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.approved = true
}

func (a *returnAuthority) proofCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.proofs
}

// registered is the ID of the sealing key that the approved return registered for the node.
func (a *returnAuthority) registered() work.Digest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return sha256.Sum256(a.delivery)
}

func serveReturnIntake(t *testing.T, root *x509.Certificate, rootKey ed25519.PrivateKey, intake agentwire.EnrollmentIntake) string {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, root, public, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	path, handler := agentwire.EnrollmentHandler(intake)
	mux := http.NewServeMux()
	mux.Handle(path, handler)
	server := httptest.NewUnstartedServer(mux)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL
}

// bindsBuildMaterial reports whether node takes build material sealed for the enrollment generation
// and sealing key: it encodes the delivery binding only for its own generation and key.
func bindsBuildMaterial(t *testing.T, node *secretfiles.Node, agent work.ID, generation work.Generation, key work.Digest) bool {
	t.Helper()
	verified, err := runtime.BindVerifiedEnvelope(work.WorkKey{InstallationID: enrollID(enrollInstallation),
		OrganizationID: enrollID(enrollOrganization), OperationID: work.ID{9}, Step: 1, TargetID: enrollID(enrollTarget)},
		work.TargetRef{Kind: work.RuntimeDocker, TargetID: enrollID(enrollTarget), AgentID: agent}, buildMaterialProbe{}, work.Digest{1})
	if err != nil {
		t.Fatal(err)
	}
	var bound bool
	_ = node.OpenBuildMaterial(t.Context(), verified, secretfiles.BuildMaterial{Generation: generation, KeyID: key},
		func(work.WorkKey, work.ID, work.Generation, work.Digest, work.ID, work.ID, string) ([]byte, error) {
			bound = true
			return nil, errors.New("binding probe")
		}, func([]byte) error { return nil })
	return bound
}

type buildMaterialProbe struct{}

func (buildMaterialProbe) Kind() work.ActionKind      { return work.ActionDeliverSecret }
func (buildMaterialProbe) Resource() work.ResourceRef { return work.ResourceRef{} }

// connectorKeyFor opens tunnel tokens with the sealing key scalar, or with the provisioned key for nil.
func connectorKeyFor(t *testing.T, scalar []byte) secretfiles.ConnectorKey {
	t.Helper()
	if scalar == nil {
		public, err := hex.DecodeString(provisionedSealingPublic)
		if err != nil {
			t.Fatal(err)
		}
		key, err := secretfiles.ParseConnectorKey([32]byte(public), []byte(provisionedSealingKey))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	identity, public, err := secretfiles.ScalarIdentity(scalar)
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Destroy()
	var key secretfiles.ConnectorKey
	if err := identity.Reveal(func(encoded []byte) error {
		var parseErr error
		key, parseErr = secretfiles.ParseConnectorKey(public, encoded)
		return parseErr
	}); err != nil {
		t.Fatal(err)
	}
	return key
}
