package bootstrap

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

const (
	enrollInstallation = "00000000-0000-4000-8000-000000000001"
	enrollOrganization = "00000000-0000-4000-8000-00000000000a"
	enrollTarget       = "00000000-0000-4000-8000-0000000000a5"
	enrollRequest      = "00000000-0000-4000-8000-0000000000e7"
	enrollChallenge    = "00000000-0000-4000-8000-0000000000c1"
)

// enrollmentAuthority is the signer side of EnrollmentService.Enroll, reduced to the checks D-028 and D-069 name.
type enrollmentAuthority struct {
	mu      sync.Mutex
	root    *x509.Certificate
	rootKey ed25519.PrivateKey
	token   []byte
	used    bool
	phase   string
	tamper  func(*agentwire.EnrollmentResult, *enrollmentAuthority)
	expires time.Time
	waiting chan struct{}
	// role is the one agent role of the server that the token names, the workload agent when unset.
	role agentwire.AgentRole

	ephemeral              *ecdh.PrivateKey
	challenge              *agentwire.SealingKeyChallenge
	csr                    []byte
	identity               ed25519.PublicKey
	delivery               work.Digest
	pollChallenge          []byte
	begins, accepts, polls int
}

func (a *enrollmentAuthority) Return(context.Context, *agentwire.ReturnRequest) (*agentwire.ReturnResponse, error) {
	return nil, errors.New("unexpected return")
}

func (a *enrollmentAuthority) Enroll(_ context.Context, request *agentwire.EnrollRequest) (*agentwire.EnrollResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case request.GetSealingKeyBegin() != nil:
		return a.begin(request.GetSealingKeyBegin())
	case request.GetEnrollment() != nil:
		return a.accept(request.GetEnrollment())
	case request.GetPoll() != nil:
		return a.poll(request.GetPoll())
	}
	return nil, errors.New("empty request")
}

func (a *enrollmentAuthority) begin(request *agentwire.EnrollmentChallengeRequest) (*agentwire.EnrollResponse, error) {
	a.begins++
	csr, err := x509.ParseCertificateRequest(request.CsrDer)
	if a.used || !bytes.Equal(request.EnrollmentToken, a.token) || request.InstallationId != enrollInstallation ||
		request.OrgId != enrollOrganization || request.TargetId != enrollTarget || err != nil || csr.CheckSignature() != nil {
		return nil, errors.New("denied")
	}
	identity, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("denied")
	}
	a.csr, a.identity = request.CsrDer, identity
	if a.ephemeral, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	a.challenge = &agentwire.SealingKeyChallenge{ChallengeId: enrollChallenge, Nonce: nonce,
		ExpiresAt:          agentwire.Timestamp(time.Now().Add(time.Minute).UTC().Truncate(time.Second)),
		EphemeralPublicKey: a.ephemeral.PublicKey().Bytes()}
	return &agentwire.EnrollResponse{SealingKeyChallenge: a.challenge}, nil
}

func (a *enrollmentAuthority) accept(request *agentwire.EnrollmentRequest) (*agentwire.EnrollResponse, error) {
	a.accepts++
	if a.used || a.challenge == nil || !bytes.Equal(request.EnrollmentToken, a.token) || !bytes.Equal(request.CsrDer, a.csr) ||
		request.SealingChallengeId != a.challenge.ChallengeId || request.InstallationId != enrollInstallation ||
		request.OrgId != enrollOrganization || request.TargetId != enrollTarget || request.TrustGeneration != 1 ||
		request.TargetKind != agentwire.ServerTarget || len(request.Roles) != 1 || request.Roles[0] != cmp.Or(a.role, agentwire.WorkloadRole) ||
		len(request.DeliveryPublicKey) != 32 {
		return nil, errors.New("denied")
	}
	keyID := sha256.Sum256(request.DeliveryPublicKey)
	body, err := workcodec.SealBindingSigningInput(workcodec.SealBinding{
		Mode: workcodec.SealEnroll, InstallationID: enrollID(enrollInstallation), OrganizationID: enrollID(enrollOrganization),
		TargetID: enrollID(enrollTarget), TrustGeneration: 1, TokenDigest: sha256.Sum256(a.token),
		IdentityKeyDigest: sha256.Sum256(a.identity), DeliveryKeyID: keyID, DeliveryPublicKey: [32]byte(request.DeliveryPublicKey),
		Challenge: workcodec.SealChallenge{ID: enrollID(a.challenge.ChallengeId), Nonce: [32]byte(a.challenge.Nonce),
			ExpiresAt: a.challenge.ExpiresAt.AsTime(), EphemeralPublicKey: [32]byte(a.challenge.EphemeralPublicKey)},
	})
	if err != nil {
		return nil, err
	}
	public, err := ecdh.X25519().NewPublicKey(request.DeliveryPublicKey)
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
	if !bytes.Equal(request.DeliveryKeyId, keyID[:]) || !hmac.Equal(mac.Sum(nil), request.DeliveryKeyProof) ||
		!ed25519.Verify(a.identity, body, request.DeliveryIdentitySignature) {
		return nil, errors.New("denied")
	}
	a.used, a.delivery, a.pollChallenge = true, keyID, make([]byte, 32)
	_, _ = rand.Read(a.pollChallenge)
	return &agentwire.EnrollResponse{Result: a.result()}, nil
}

func (a *enrollmentAuthority) poll(request *agentwire.EnrollmentPoll) (*agentwire.EnrollResponse, error) {
	a.polls++
	input, err := agentwire.SigningInput(request)
	if err != nil || !a.used || request.EnrollmentId != enrollRequest || !bytes.Equal(request.Challenge, a.pollChallenge) ||
		!ed25519.Verify(a.identity, input, request.Proof) {
		return nil, errors.New("denied")
	}
	result := a.result()
	switch a.phase {
	case "issued":
		expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
		result.State, result.AgentId, result.EnrollmentGeneration = agentwire.EnrollmentIssued, enrollRequest, 1
		result.CertificateChainDer = [][]byte{a.leaf(a.identity, enrollRequest, 1, expires), a.root.Raw}
		result.CertificateExpiresAt = agentwire.Timestamp(expires)
		if a.tamper != nil {
			a.tamper(result, a)
		}
	case "denied":
		result.State = agentwire.EnrollmentDenied
	case "expired":
		result.State = agentwire.EnrollmentExpired
	default:
		if a.waiting != nil {
			close(a.waiting)
			a.waiting = nil
		}
	}
	return &agentwire.EnrollResponse{Result: result}, nil
}

func (a *enrollmentAuthority) result() *agentwire.EnrollmentResult {
	return &agentwire.EnrollmentResult{EnrollmentId: enrollRequest, State: agentwire.EnrollmentPending, PollChallenge: a.pollChallenge,
		RequestExpiresAt: agentwire.Timestamp(a.expires), TrustGeneration: 1, DeliveryKeyId: a.delivery[:]}
}

func (a *enrollmentAuthority) leaf(public ed25519.PublicKey, agent string, generation int, expires time.Time) []byte {
	uri, err := url.Parse("urn:codename:node:" + strings.Join([]string{enrollInstallation, enrollOrganization, agent, enrollTarget}, ":") +
		":" + string(rune('0'+generation)) + ":1")
	if err != nil {
		panic(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Minute), NotAfter: expires, URIs: []*url.URL{uri},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, a.root, public, a.rootKey)
	if err != nil {
		panic(err)
	}
	return der
}

func (a *enrollmentAuthority) set(change func(*enrollmentAuthority)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	change(a)
}

func (a *enrollmentAuthority) counts() (begins, accepts, polls int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.begins, a.accepts, a.polls
}

func enrollID(value string) work.ID {
	id, err := work.ParseID(value)
	if err != nil {
		panic(err)
	}
	return id
}

type enrollFixture struct {
	t         *testing.T
	dir       string
	authority *enrollmentAuthority
	limited   int
	requests  int
	mu        sync.Mutex
	output    bytes.Buffer
}

func enrollRoot(t *testing.T) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, public, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return root, key
}

func newEnrollFixture(t *testing.T) *enrollFixture {
	t.Helper()
	root, rootKey := enrollRoot(t)
	secret := make([]byte, enrollmentSecret)
	_, _ = rand.Read(secret)
	f := &enrollFixture{t: t, dir: t.TempDir(), authority: &enrollmentAuthority{
		root: root, rootKey: rootKey, token: base64.RawURLEncoding.AppendEncode([]byte(enrollmentPrefix), secret),
		expires: time.Now().Add(time.Minute).UTC().Truncate(time.Second),
	}}
	serverPublic, serverKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, root, serverPublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	path, handler := agentwire.EnrollmentHandler(f.authority)
	mux := http.NewServeMux()
	mux.Handle(path, handler)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests++
		limited := f.limited > 0
		if limited {
			f.limited--
		}
		f.mu.Unlock()
		if limited {
			http.Error(w, "enrollment rate limited", http.StatusTooManyRequests)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}}}
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)

	f.write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0o644)
	if err := os.Mkdir(filepath.Join(f.dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(root.Raw)
	f.configure(map[string]any{
		"Identity": f.path("node.key"), "Certificate": f.path("node.pem"), "CA": f.path("ca.pem"),
		"CAFingerprint": hex.EncodeToString(fingerprint[:]), "Journal": f.path("journal.db"),
		"InstallationID": enrollInstallation, "OrganizationID": enrollOrganization, "TargetID": enrollTarget, "TrustGeneration": 1,
		"SigningKeyID": "work-test", "SigningPublicKey": hex.EncodeToString(make([]byte, ed25519.PublicKeySize)),
		"EnrollmentAddress": server.URL, "ReturnDirectory": f.path("state"),
	})
	return f
}

func (f *enrollFixture) path(name string) string { return filepath.Join(f.dir, name) }

func (f *enrollFixture) write(name string, body []byte, mode os.FileMode) {
	f.t.Helper()
	if err := os.WriteFile(f.path(name), body, mode); err != nil {
		f.t.Fatal(err)
	}
}

func (f *enrollFixture) configure(fields map[string]any) {
	f.t.Helper()
	body, err := json.Marshal(fields)
	if err != nil {
		f.t.Fatal(err)
	}
	_ = os.Remove(f.path("session.json"))
	f.write("session.json", body, 0o600)
}

func (f *enrollFixture) fields() map[string]any {
	f.t.Helper()
	body, err := os.ReadFile(f.path("session.json"))
	if err != nil {
		f.t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(body, &fields); err != nil {
		f.t.Fatal(err)
	}
	return fields
}

func (f *enrollFixture) command() enrollment {
	return enrollment{path: f.path("session.json"), output: &f.output, retry: 5 * time.Millisecond, window: 2 * time.Second, slack: time.Second}
}

func (f *enrollFixture) run(ctx context.Context, stdin io.Reader) error {
	f.t.Helper()
	return f.command().run(ctx, stdin)
}

func (f *enrollFixture) served() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

func (f *enrollFixture) state() enrollmentState {
	f.t.Helper()
	var state enrollmentState
	found, err := readReturnState(f.path("state/enrollment.json"), &state)
	if err != nil || !found {
		f.t.Fatalf("enrollment state: found=%t err=%v", found, err)
	}
	return state
}

// secrets lists the token and both private keys in the encodings a file or a log line could carry.
func (f *enrollFixture) secrets() map[string][]byte {
	f.t.Helper()
	key, err := os.ReadFile(f.path("node.key"))
	if err != nil {
		f.t.Fatal(err)
	}
	block, _ := pem.Decode(key)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		f.t.Fatal(err)
	}
	seed, sealing := parsed.(ed25519.PrivateKey).Seed(), f.state().SealingKey
	return map[string][]byte{"token": f.authority.token, "identity key": []byte(base64.StdEncoding.EncodeToString(block.Bytes)),
		"identity seed": []byte(base64.StdEncoding.EncodeToString(seed)), "identity seed hex": []byte(hex.EncodeToString(seed)),
		"sealing key": []byte(base64.StdEncoding.EncodeToString(sealing)), "sealing key hex": []byte(hex.EncodeToString(sealing))}
}

// assertNoSecret fails when the token or a private key reached the output or a file other than its own.
func (f *enrollFixture) assertNoSecret() {
	f.t.Helper()
	secrets := f.secrets()
	absent := func(where string, body []byte, own string) {
		for name, secret := range secrets {
			if (own == "" || !strings.HasPrefix(name, own)) && bytes.Contains(body, secret) {
				f.t.Fatalf("%s reached %s", name, where)
			}
		}
	}
	absent("the command output", f.output.Bytes(), "")
	tree := os.DirFS(f.dir)
	err := fs.WalkDir(tree, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		body, err := fs.ReadFile(tree, path)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if entry.Name() != "ca.pem" && info.Mode().Perm() != 0o600 {
			f.t.Fatalf("%s has mode %v", path, info.Mode().Perm())
		}
		absent(path, body, map[string]string{"node.key": "identity key", "enrollment.json": "sealing key"}[entry.Name()])
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *enrollFixture) token() io.Reader {
	return bytes.NewReader(append(bytes.Clone(f.authority.token), '\n'))
}

func (f *enrollFixture) assertIssued() {
	f.t.Helper()
	pair, err := tls.LoadX509KeyPair(f.path("node.pem"), f.path("node.key"))
	if err != nil {
		f.t.Fatal(err)
	}
	fields := f.fields()
	if fields["AgentID"] != enrollRequest || fields["EnrollmentGeneration"] != float64(1) || len(pair.Certificate) != 2 ||
		!bytes.Equal(pair.Certificate[1], f.authority.root.Raw) || fields["EnrollmentAddress"] == "" || fields["SigningKeyID"] != "work-test" {
		f.t.Fatalf("issued identity is incomplete: %v", fields)
	}
	raw, err := os.ReadFile(f.path("session.json"))
	if err != nil {
		f.t.Fatal(err)
	}
	var config sessionConfig
	if err := json.Unmarshal(raw, &config, json.RejectUnknownMembers(true)); err != nil || !config.valid() {
		f.t.Fatalf("the agent cannot start from the written configuration: %v", err)
	}
	if !strings.Contains(f.output.String(), "enrolled as agent "+enrollRequest+"\n") {
		f.t.Fatalf("output: %s", f.output.String())
	}
}

func (f *enrollFixture) assertNotIssued() {
	f.t.Helper()
	if _, err := os.Lstat(f.path("node.pem")); !errors.Is(err, os.ErrNotExist) {
		f.t.Fatalf("a certificate was installed: %v", err)
	}
	if fields := f.fields(); fields["AgentID"] != nil || fields["EnrollmentGeneration"] != nil {
		f.t.Fatalf("the session configuration names an agent: %v", fields)
	}
}

func TestEnrollmentIssuesIdentityAfterApproval(t *testing.T) {
	f := newEnrollFixture(t)
	waiting := make(chan struct{})
	f.authority.waiting = waiting
	go func() {
		<-waiting
		f.authority.set(func(a *enrollmentAuthority) { a.phase = "issued" })
	}()
	if err := f.run(t.Context(), f.token()); err != nil {
		t.Fatalf("%v: %s", err, f.output.String())
	}
	f.assertIssued()
	f.assertNoSecret()
	fingerprint := sha256.Sum256(f.state().CSR)
	if !strings.Contains(f.output.String(), "enrollment fingerprint sha256:"+hex.EncodeToString(fingerprint[:])+"\n") ||
		!strings.Contains(f.output.String(), "enrollment "+enrollRequest+" is waiting for approval\n") {
		t.Fatalf("the operator cannot compare the fingerprint: %s", f.output.String())
	}
	if begins, accepts, polls := f.authority.counts(); begins != 1 || accepts != 1 || polls < 2 {
		t.Fatalf("requests: begin=%d enrollment=%d poll=%d", begins, accepts, polls)
	}

	served := f.served()
	f.output.Reset()
	if err := f.run(t.Context(), nil); err != nil || f.served() != served ||
		f.output.String() != "already enrolled as agent "+enrollRequest+"\n" {
		t.Fatalf("a rerun changed the enrolled node: %v %q", err, f.output.String())
	}
}

func TestEnrollmentResumesWithTheSameKey(t *testing.T) {
	f := newEnrollFixture(t)
	waiting := make(chan struct{})
	f.authority.waiting = waiting
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		<-waiting
		cancel()
	}()
	if err := f.run(ctx, f.token()); !errors.Is(err, errEnrollmentInterrupted) {
		t.Fatalf("interrupted run: %v", err)
	}
	f.assertNotIssued()
	before := f.state()
	key, err := os.ReadFile(f.path("node.key"))
	if err != nil {
		t.Fatal(err)
	}
	f.authority.set(func(a *enrollmentAuthority) { a.phase = "issued" })
	if err := f.run(t.Context(), nil); err != nil {
		t.Fatalf("resumed run: %v: %s", err, f.output.String())
	}
	f.assertIssued()
	f.assertNoSecret()
	after, err := os.ReadFile(f.path("node.key"))
	if err != nil {
		t.Fatal(err)
	}
	if begins, accepts, _ := f.authority.counts(); begins != 1 || accepts != 1 || !bytes.Equal(key, after) ||
		!bytes.Equal(before.CSR, f.state().CSR) || !bytes.Equal(before.SealingKey, f.state().SealingKey) {
		t.Fatalf("the rerun did not continue the first request: begin=%d enrollment=%d", begins, accepts)
	}
}

func TestEnrollmentStopsOnOperatorDecisionOrExpiry(t *testing.T) {
	for phase, want := range map[string]error{"denied": errEnrollmentDenied, "expired": errEnrollmentExpired} {
		t.Run(phase, func(t *testing.T) { assertEnrollmentStops(t, phase, want) })
	}
}

// assertEnrollmentStops ends a request in the given phase and continues with a new token and the same keys.
func assertEnrollmentStops(t *testing.T, phase string, want error) {
	t.Helper()
	f := newEnrollFixture(t)
	f.authority.phase = phase
	if err := f.run(t.Context(), f.token()); !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
	f.assertNotIssued()
	f.assertNoSecret()
	closed := f.state()
	if closed.EnrollmentID != "" || len(closed.PollChallenge) != 0 || !closed.RequestExpiresAt.IsZero() {
		t.Fatalf("the finished request is still pending: %+v", closed)
	}

	_, _, polls := f.authority.counts()
	if err := f.run(t.Context(), nil); !errors.Is(err, errEnrollmentToken) {
		t.Fatalf("a finished request resumed without a token: %v", err)
	}
	if _, _, again := f.authority.counts(); again != polls {
		t.Fatal("the finished request was polled again")
	}
	secret := make([]byte, enrollmentSecret)
	_, _ = rand.Read(secret)
	f.authority.set(func(a *enrollmentAuthority) {
		a.token, a.used, a.phase = base64.RawURLEncoding.AppendEncode([]byte(enrollmentPrefix), secret), false, "issued"
	})
	if err := f.run(t.Context(), f.token()); err != nil {
		t.Fatalf("a new token did not continue with the node key: %v", err)
	}
	f.assertIssued()
	if !bytes.Equal(closed.CSR, f.state().CSR) || !bytes.Equal(closed.SealingKey, f.state().SealingKey) {
		t.Fatal("the new token replaced the node keys")
	}
}

func TestEnrollmentRefusesSpentToken(t *testing.T) {
	f := newEnrollFixture(t)
	f.authority.used = true
	started := time.Now()
	if err := f.run(t.Context(), f.token()); !errors.Is(err, errEnrollmentRefused) {
		t.Fatalf("a spent token was not refused: %v", err)
	}
	if begins, accepts, polls := f.authority.counts(); begins != 1 || accepts != 0 || polls != 0 || time.Since(started) > time.Second {
		t.Fatalf("a refusal was retried: begin=%d enrollment=%d poll=%d", begins, accepts, polls)
	}
	f.assertNotIssued()
	f.assertNoSecret()
	if state := f.state(); state.EnrollmentID != "" {
		t.Fatalf("a refused token left a pending request: %+v", state)
	}
}

func TestEnrollmentTakesTheTokenOnlyFromStandardInput(t *testing.T) {
	f := newEnrollFixture(t)
	token := string(f.authority.token)
	t.Setenv(sessionConfigEnv, f.path("session.json"))
	t.Setenv("CODENAME_ENROLLMENT_TOKEN", token)
	for name, args := range map[string][]string{"argument": {token}, "flag": {"--token", token}, "file flag": {"--token-file", f.path("ca.pem")}} {
		var output bytes.Buffer
		if code := Run(t.Context(), append([]string{enrollCommand}, args...), &output); code != 2 || output.String() != enrollUsage+"\n" {
			t.Fatalf("%s: exit %d: %s", name, code, output.String())
		}
	}
	for name, input := range map[string]string{
		"empty": "", "environment only": "\n", "other credential": "cdn_ci_" + token[len(enrollmentPrefix):], "short": token[:len(token)-1],
		"long": token + "A", "two lines": token + "\n\n", "padding": token[:len(token)-1] + "=", "alphabet": token[:len(token)-1] + "+",
		"trailing bits": token[:len(token)-1] + "B", "leading space": " " + token,
	} {
		var output bytes.Buffer
		if code := runEnrollment(t.Context(), nil, strings.NewReader(input), &output); code != 2 ||
			!strings.HasSuffix(output.String(), errEnrollmentToken.Error()+"\n") || strings.Contains(output.String(), token) {
			t.Fatalf("%s: exit %d: %s", name, code, output.String())
		}
	}
	if code := runEnrollment(t.Context(), nil, nil, io.Discard); code != 2 || f.served() != 0 {
		t.Fatalf("a rejected token reached the control plane: exit %d, requests %d", code, f.served())
	}
	f.assertNotIssued()

	f.authority.phase = "issued"
	var output bytes.Buffer
	if code := runEnrollment(t.Context(), nil, strings.NewReader(token+"\r\n"), &output); code != 0 {
		t.Fatalf("exit %d: %s", code, output.String())
	}
	f.output = output
	f.assertIssued()
	f.assertNoSecret()
}

func TestEnrollmentRetriesWhenTheListenerLimitsRequests(t *testing.T) {
	f := newEnrollFixture(t)
	f.authority.phase = "issued"
	f.limited = 3
	if err := f.run(t.Context(), f.token()); err != nil {
		t.Fatalf("%v: %s", err, f.output.String())
	}
	f.assertIssued()
	if begins, accepts, _ := f.authority.counts(); begins != 1 || accepts != 1 || f.served() < 6 {
		t.Fatalf("begin=%d enrollment=%d served=%d", begins, accepts, f.served())
	}
}

func TestEnrollmentGivesUpWhenTheDecisionNeverArrives(t *testing.T) {
	t.Run("token", func(t *testing.T) {
		f := newEnrollFixture(t)
		f.limited = 1 << 20
		command := f.command()
		command.window = 250 * time.Millisecond
		if err := command.run(t.Context(), f.token()); !errors.Is(err, errEnrollmentUnknown) {
			t.Fatalf("unreachable enrollment: %v", err)
		}
		if begins, _, _ := f.authority.counts(); begins != 0 || f.served() < 2 {
			t.Fatalf("begin=%d served=%d", begins, f.served())
		}
		f.assertNotIssued()
	})
	t.Run("approval", func(t *testing.T) {
		f := newEnrollFixture(t)
		f.authority.expires = time.Now().Add(1500 * time.Millisecond)
		command := f.command()
		command.slack = 100 * time.Millisecond
		started := time.Now()
		if err := command.run(t.Context(), f.token()); !errors.Is(err, errEnrollmentUnknown) {
			t.Fatalf("pending enrollment: %v", err)
		}
		if _, _, polls := f.authority.counts(); polls < 2 || time.Now().Before(f.authority.expires) || time.Since(started) > 5*time.Second {
			t.Fatalf("polls=%d elapsed=%v", polls, time.Since(started))
		}
		f.assertNotIssued()
		if f.state().EnrollmentID != enrollRequest {
			t.Fatal("an undecided request was forgotten")
		}
	})
}

func TestEnrollmentRejectsIdentityItDidNotRequest(t *testing.T) {
	otherRoot, otherKey := enrollRoot(t)
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged := &enrollmentAuthority{root: otherRoot, rootKey: otherKey}
	for name, tamper := range map[string]func(*agentwire.EnrollmentResult, *enrollmentAuthority){
		"another key": func(r *agentwire.EnrollmentResult, a *enrollmentAuthority) {
			r.CertificateChainDer[0] = a.leaf(otherPublic, enrollRequest, 1, r.CertificateExpiresAt.AsTime())
		},
		"another agent": func(r *agentwire.EnrollmentResult, a *enrollmentAuthority) {
			r.CertificateChainDer[0] = a.leaf(a.identity, enrollTarget, 1, r.CertificateExpiresAt.AsTime())
		},
		"another generation": func(r *agentwire.EnrollmentResult, a *enrollmentAuthority) {
			r.CertificateChainDer[0] = a.leaf(a.identity, enrollRequest, 2, r.CertificateExpiresAt.AsTime())
		},
		"another authority": func(r *agentwire.EnrollmentResult, a *enrollmentAuthority) {
			r.CertificateChainDer = [][]byte{forged.leaf(a.identity, enrollRequest, 1, r.CertificateExpiresAt.AsTime()), otherRoot.Raw}
		},
		"unsigned by the pinned authority": func(r *agentwire.EnrollmentResult, a *enrollmentAuthority) {
			r.CertificateChainDer[0] = forged.leaf(a.identity, enrollRequest, 1, r.CertificateExpiresAt.AsTime())
		},
		"authority as the node": func(r *agentwire.EnrollmentResult, a *enrollmentAuthority) {
			r.CertificateChainDer[0] = a.root.Raw
		},
		"no chain": func(r *agentwire.EnrollmentResult, _ *enrollmentAuthority) {
			r.CertificateChainDer = r.CertificateChainDer[:1]
		},
		"another expiry": func(r *agentwire.EnrollmentResult, _ *enrollmentAuthority) {
			r.CertificateExpiresAt = agentwire.Timestamp(r.CertificateExpiresAt.AsTime().Add(time.Hour))
		},
		"reported agent":    func(r *agentwire.EnrollmentResult, _ *enrollmentAuthority) { r.AgentId = enrollTarget },
		"missing agent":     func(r *agentwire.EnrollmentResult, _ *enrollmentAuthority) { r.AgentId = "" },
		"later generation":  func(r *agentwire.EnrollmentResult, _ *enrollmentAuthority) { r.EnrollmentGeneration = 2 },
		"trust generation":  func(r *agentwire.EnrollmentResult, _ *enrollmentAuthority) { r.TrustGeneration = 2 },
		"another seal":      func(r *agentwire.EnrollmentResult, _ *enrollmentAuthority) { r.DeliveryKeyId = make([]byte, 32) },
		"unspecified state": func(r *agentwire.EnrollmentResult, _ *enrollmentAuthority) { r.State = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			f := newEnrollFixture(t)
			f.authority.phase, f.authority.tamper = "issued", tamper
			if err := f.run(t.Context(), f.token()); !errors.Is(err, errcode.AGENT001) {
				t.Fatalf("a foreign identity was installed: %v", err)
			}
			f.assertNotIssued()
		})
	}
}

func TestEnrollmentRejectsUnboundReceipt(t *testing.T) {
	for name, tamper := range map[string]func(*agentwire.EnrollmentResult){
		"enrollment":       func(r *agentwire.EnrollmentResult) { r.EnrollmentId = "request" },
		"state":            func(r *agentwire.EnrollmentResult) { r.State = agentwire.EnrollmentIssued },
		"challenge":        func(r *agentwire.EnrollmentResult) { r.PollChallenge = r.PollChallenge[:31] },
		"expiry":           func(r *agentwire.EnrollmentResult) { r.RequestExpiresAt = nil },
		"trust generation": func(r *agentwire.EnrollmentResult) { r.TrustGeneration = 2 },
		"seal":             func(r *agentwire.EnrollmentResult) { r.DeliveryKeyId = make([]byte, 32) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newEnrollFixture(t)
			f.authority.phase = "issued"
			path, handler := agentwire.EnrollmentHandler(tamperedReceipt{f.authority, tamper})
			mux := http.NewServeMux()
			mux.Handle(path, handler)
			server := httptest.NewUnstartedServer(mux)
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{enrollServer(t, f.authority)}}
			server.EnableHTTP2 = true
			server.StartTLS()
			t.Cleanup(server.Close)
			fields := f.fields()
			fields["EnrollmentAddress"] = server.URL
			f.configure(fields)
			if err := f.run(t.Context(), f.token()); !errors.Is(err, errEnrollmentRefused) {
				t.Fatalf("an unbound receipt was accepted: %v", err)
			}
			f.assertNotIssued()
			if _, _, polls := f.authority.counts(); polls != 0 || f.state().EnrollmentID != "" {
				t.Fatalf("an unbound receipt was kept: polls=%d", polls)
			}
		})
	}
}

type tamperedReceipt struct {
	*enrollmentAuthority
	tamper func(*agentwire.EnrollmentResult)
}

func (a tamperedReceipt) Enroll(ctx context.Context, request *agentwire.EnrollRequest) (*agentwire.EnrollResponse, error) {
	response, err := a.enrollmentAuthority.Enroll(ctx, request)
	if err == nil && request.GetEnrollment() != nil {
		a.tamper(response.Result)
	}
	return response, err
}

func enrollServer(t *testing.T, a *enrollmentAuthority) tls.Certificate {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(3), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, a.root, public, a.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestEnrollmentRequiresPinnedPrivateConfiguration(t *testing.T) {
	for name, change := range map[string]func(*enrollFixture, map[string]any){
		"unknown member":        func(_ *enrollFixture, c map[string]any) { c["Token"] = "cdn_et_" },
		"no enrollment address": func(_ *enrollFixture, c map[string]any) { delete(c, "EnrollmentAddress"); delete(c, "ReturnDirectory") },
		"no state directory":    func(_ *enrollFixture, c map[string]any) { delete(c, "ReturnDirectory") },
		"no installation":       func(_ *enrollFixture, c map[string]any) { delete(c, "InstallationID") },
		"no organization":       func(_ *enrollFixture, c map[string]any) { delete(c, "OrganizationID") },
		"no target":             func(_ *enrollFixture, c map[string]any) { delete(c, "TargetID") },
		"no trust generation":   func(_ *enrollFixture, c map[string]any) { delete(c, "TrustGeneration") },
		"no signing key":        func(_ *enrollFixture, c map[string]any) { delete(c, "SigningPublicKey") },
		"another authority":     func(_ *enrollFixture, c map[string]any) { c["CAFingerprint"] = hex.EncodeToString(make([]byte, 32)) },
		"plain address": func(_ *enrollFixture, c map[string]any) {
			c["EnrollmentAddress"] = strings.Replace(c["EnrollmentAddress"].(string), "https://", "http://", 1)
		},
		"half enrolled":          func(_ *enrollFixture, c map[string]any) { c["AgentID"] = enrollRequest },
		"enrolled without a key": func(_ *enrollFixture, c map[string]any) { c["AgentID"], c["EnrollmentGeneration"] = enrollRequest, 1 },
		"shared state directory": func(f *enrollFixture, _ map[string]any) {
			if err := os.Chmod(f.path("state"), 0o750); err != nil {
				f.t.Fatal(err)
			}
		},
		"relative identity":    func(_ *enrollFixture, c map[string]any) { c["Identity"] = "node.key" },
		"relative certificate": func(_ *enrollFixture, c map[string]any) { c["Certificate"] = "node.pem" },
		"readable identity": func(f *enrollFixture, _ map[string]any) {
			_, key, _ := ed25519.GenerateKey(rand.Reader)
			der, _ := x509.MarshalPKCS8PrivateKey(key)
			f.write("node.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o644)
		},
		"another key type": func(f *enrollFixture, _ map[string]any) {
			f.write("node.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("key")}), 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEnrollFixture(t)
			f.authority.phase = "issued"
			fields := f.fields()
			change(f, fields)
			f.configure(fields)
			if err := f.run(t.Context(), f.token()); !errors.Is(err, errcode.AGENT001) {
				t.Fatalf("got %v", err)
			}
			if f.served() != 0 {
				t.Fatalf("%d requests left the node", f.served())
			}
		})
	}
}

func TestEnrollmentRefusesReadableConfiguration(t *testing.T) {
	f := newEnrollFixture(t)
	if err := os.Chmod(f.path("session.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.run(t.Context(), f.token()); !errors.Is(err, errcode.AGENT001) || f.served() != 0 {
		t.Fatalf("got %v", err)
	}
}

func TestEnrollmentRefusesRequestStagedForAnotherKey(t *testing.T) {
	f := newEnrollFixture(t)
	f.authority.used = true
	if err := f.run(t.Context(), f.token()); !errors.Is(err, errEnrollmentRefused) {
		t.Fatal(err)
	}
	if err := os.Remove(f.path("node.key")); err != nil {
		t.Fatal(err)
	}
	f.authority.set(func(a *enrollmentAuthority) { a.used, a.phase = false, "issued" })
	served := f.served()
	if err := f.run(t.Context(), f.token()); !errors.Is(err, errcode.AGENT001) || f.served() != served {
		t.Fatalf("a request staged for another key was sent: %v", err)
	}
}

func TestEnrollmentKeepsAnExistingNodeKey(t *testing.T) {
	f := newEnrollFixture(t)
	f.authority.phase = "issued"
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	f.write("node.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	if err := f.run(t.Context(), f.token()); err != nil {
		t.Fatal(err)
	}
	f.assertIssued()
	if !f.authority.identity.Equal(key.Public()) {
		t.Fatal("the request used another key")
	}
	if err := installFile(f.path("node.key"), []byte("replacement"), os.Link); !errors.Is(err, os.ErrExist) {
		t.Fatalf("an existing key file was replaced: %v", err)
	}
}
