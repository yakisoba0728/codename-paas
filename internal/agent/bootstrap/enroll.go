package bootstrap

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/codename-dev/codename/internal/platform/config"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

const (
	enrollCommand = "enroll"
	enrollUsage   = "usage: codename-agent enroll [--bootstrap-config FILE] < ENROLLMENT_TOKEN"
	// The enrollment listener admits twelve requests a minute from one address.
	enrollmentRetry = 10 * time.Second
	// D-028 limits a token and the request it opens to ten minutes.
	enrollmentWindow     = 10 * time.Minute
	enrollmentClockError = time.Minute
	enrollmentCall       = 12 * time.Second
	enrollmentPrefix     = "cdn_et_"
	enrollmentSecret     = 32
)

var (
	errEnrollmentToken       = errors.New("an enrollment token is required on standard input")
	errEnrollmentRefused     = errors.New("enrollment was refused")
	errEnrollmentDenied      = errors.New("enrollment was denied")
	errEnrollmentExpired     = errors.New("enrollment expired")
	errEnrollmentUnknown     = errors.New("enrollment status is unknown")
	errEnrollmentInterrupted = errors.New("enrollment was interrupted")
)

// enrollmentState keeps the request material of one node key so that a rerun resumes it.
type enrollmentState struct {
	CSR, SealingKey  []byte
	EnrollmentID     string
	PollChallenge    []byte
	RequestExpiresAt time.Time
}

type enrollment struct {
	path                 string
	config               sessionConfig
	output               io.Writer
	retry, window, slack time.Duration
}

func runEnrollment(ctx context.Context, args []string, stdin io.Reader, output io.Writer) int {
	flags := flag.NewFlagSet(enrollCommand, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	template := flags.String("bootstrap-config", "", "pre-enrollment configuration")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		_, _ = fmt.Fprintln(output, enrollUsage)
		return 2
	}
	e := enrollment{path: os.Getenv(sessionConfigEnv),
		output: output, retry: enrollmentRetry, window: enrollmentWindow, slack: enrollmentClockError}
	if *template != "" && prepareEnrollmentConfig(e.path, *template) != nil {
		_, _ = fmt.Fprintln(output, errcode.AGENT001)
		return 2
	}
	if err := e.run(ctx, stdin); err != nil {
		_, _ = fmt.Fprintln(output, err)
		return 2
	}
	return 0
}

func (e enrollment) run(ctx context.Context, stdin io.Reader) error {
	raw, err := config.ReadPrivate(e.path)
	if err != nil {
		return errcode.AGENT001
	}
	if json.Unmarshal(raw, &e.config, json.RejectUnknownMembers(true)) != nil || !e.config.scoped() || !e.config.enrollmentRole() || e.config.EnrollmentAddress == "" {
		return errcode.AGENT001
	}
	if e.config.AgentID != (work.ID{}) || e.config.EnrollmentGeneration != 0 {
		return e.enrolled()
	}
	if err := checkReturnDirectory(e.config.ReturnDirectory); err != nil {
		return errcode.New(errcode.AGENT001, err)
	}
	for _, path := range []string{e.config.Identity, e.config.Certificate} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return errcode.AGENT001
		}
	}
	root, digest, err := e.config.pinnedCA()
	if err != nil {
		return err
	}
	intake, err := agentwire.NewEnrollmentClient(e.config.EnrollmentAddress, root, digest)
	if err != nil {
		return errcode.New(errcode.AGENT001, err)
	}
	defer intake.CloseIdleConnections()
	key, err := enrollmentIdentity(e.config.Identity)
	if err != nil {
		return errcode.New(errcode.AGENT001, err)
	}
	state, seal, err := e.stage(key)
	if err != nil {
		return errcode.New(errcode.AGENT001, err)
	}
	defer clear(state.SealingKey)
	fingerprint := sha256.Sum256(state.CSR)
	_, _ = fmt.Fprintf(e.output, "enrollment fingerprint sha256:%s\n", hex.EncodeToString(fingerprint[:]))
	if state.EnrollmentID == "" {
		token, err := readEnrollmentToken(stdin)
		if err != nil {
			return err
		}
		err = e.submit(ctx, intake, &state, token, key, seal)
		clear(token)
		if err != nil {
			return err
		}
	}
	return e.await(ctx, intake, state, root.Raw, key, seal)
}

// enrolled accepts a rerun only when the recorded identity is complete.
func (e enrollment) enrolled() error {
	if !e.config.valid() {
		return errcode.AGENT001
	}
	if _, err := tls.LoadX509KeyPair(e.config.Certificate, e.config.Identity); err != nil {
		return errcode.AGENT001
	}
	_, _ = fmt.Fprintf(e.output, "already enrolled as agent %s\n", e.config.AgentID)
	return nil
}

const enrollmentStateFile = "enrollment.json"

func (e enrollment) statePath() string {
	return filepath.Join(e.config.ReturnDirectory, enrollmentStateFile)
}

// stage persists the CSR and the sealing key before either leaves the node.
func (e enrollment) stage(key ed25519.PrivateKey) (enrollmentState, *ecdh.PrivateKey, error) {
	var state enrollmentState
	found, err := readReturnState(e.statePath(), &state)
	if err != nil {
		return state, nil, err
	}
	if found {
		csr, err := x509.ParseCertificateRequest(state.CSR)
		if err != nil || csr.CheckSignature() != nil || !key.Public().(ed25519.PublicKey).Equal(csr.PublicKey) {
			return state, nil, errcode.AGENT001
		}
		seal, err := ecdh.X25519().NewPrivateKey(state.SealingKey)
		return state, seal, err
	}
	seal, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return state, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, new(x509.CertificateRequest), key)
	if err != nil {
		return state, nil, err
	}
	state = enrollmentState{CSR: csr, SealingKey: seal.Bytes()}
	return state, seal, writeReturnState(e.statePath(), state)
}

// enrollmentIdentity creates the node key once and never replaces an existing one.
func enrollmentIdentity(path string) (ed25519.PrivateKey, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		defer clear(der)
		body := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		defer clear(body)
		return key, installFile(path, body, os.Link)
	}
	body, err := config.ReadPrivate(path)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	block, rest := pem.Decode(body)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errcode.AGENT001
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errcode.AGENT001
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errcode.AGENT001
	}
	return key, nil
}

// readEnrollmentToken takes the token from standard input only, so it reaches neither argv nor the environment.
func readEnrollmentToken(stdin io.Reader) ([]byte, error) {
	if stdin == nil {
		return nil, errEnrollmentToken
	}
	size := len(enrollmentPrefix) + base64.RawURLEncoding.EncodedLen(enrollmentSecret)
	raw, err := io.ReadAll(io.LimitReader(stdin, int64(size)+3))
	defer clear(raw)
	token := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
	var secret [enrollmentSecret]byte
	defer clear(secret[:])
	if err != nil || len(token) != size || !bytes.HasPrefix(token, []byte(enrollmentPrefix)) {
		return nil, errEnrollmentToken
	}
	if n, err := base64.RawURLEncoding.Strict().Decode(secret[:], token[len(enrollmentPrefix):]); err != nil || n != len(secret) {
		return nil, errEnrollmentToken
	}
	return bytes.Clone(token), nil
}

// submit spends the token. A refusal is final; any other failure is retried while the token can still be valid.
func (e enrollment) submit(ctx context.Context, intake *agentwire.EnrollmentClient, state *enrollmentState, token []byte,
	key ed25519.PrivateKey, seal *ecdh.PrivateKey) error {
	deadline := time.Now().Add(e.window)
	for {
		result, err := e.request(ctx, intake, state.CSR, token, key, seal)
		if err == nil {
			state.EnrollmentID, state.PollChallenge = result.EnrollmentId, result.PollChallenge
			state.RequestExpiresAt = result.RequestExpiresAt.AsTime()
			if err := writeReturnState(e.statePath(), *state); err != nil {
				return errcode.New(errcode.AGENT001, err)
			}
			return nil
		}
		if agentwire.IsDenied(err) || errors.Is(err, errcode.AGENT001) {
			return errEnrollmentRefused
		}
		if err := e.pause(ctx, deadline); err != nil {
			return err
		}
	}
}

func (e enrollment) request(ctx context.Context, intake *agentwire.EnrollmentClient, csr, token []byte,
	key ed25519.PrivateKey, seal *ecdh.PrivateKey) (*agentwire.EnrollmentResult, error) {
	ctx, cancel := context.WithTimeout(ctx, enrollmentCall)
	defer cancel()
	c := e.config
	installation, organization, target := c.InstallationID.String(), c.OrganizationID.String(), c.TargetID.String()
	begun, err := intake.Enroll(ctx, &agentwire.EnrollRequest{Input: &agentwire.EnrollRequestChallenge{SealingKeyBegin: &agentwire.EnrollmentChallengeRequest{
		EnrollmentToken: token, InstallationId: installation, OrgId: organization, TargetId: target, CsrDer: csr,
	}}})
	if err != nil {
		return nil, err
	}
	challenge := begun.GetSealingKeyChallenge()
	proof, err := proveSeal(workcodec.SealBinding{
		Mode: workcodec.SealEnroll, InstallationID: c.InstallationID, OrganizationID: c.OrganizationID, TargetID: c.TargetID,
		TrustGeneration: work.Generation(c.TrustGeneration), TokenDigest: sha256.Sum256(token),
	}, sealChallenge{challenge.GetChallengeId(), challenge.GetNonce(), challenge.GetEphemeralPublicKey(), challenge.GetExpiresAt()}, seal, key)
	if err != nil {
		return nil, errcode.New(errcode.AGENT001, err)
	}
	kind, role := agentwire.ServerTarget, agentwire.WorkloadRole
	switch c.Role {
	case clusterConnector:
		kind, role = agentwire.ClusterTarget, agentwire.ClusterConnector
	case "builder":
		role = agentwire.BuilderRole
	case "edge":
		role = agentwire.EdgeRole
	}
	accepted, err := intake.Enroll(ctx, &agentwire.EnrollRequest{Input: &agentwire.EnrollRequestEnrollment{Enrollment: &agentwire.EnrollmentRequest{
		EnrollmentToken: token, InstallationId: installation, OrgId: organization, TargetId: target,
		TargetKind: kind, Roles: []agentwire.AgentRole{role}, TrustGeneration: c.TrustGeneration,
		CsrDer: csr, DeliveryPublicKey: proof.public[:], DeliveryKeyId: proof.keyID[:], DeliveryKeyProof: proof.possession,
		DeliveryIdentitySignature: proof.signature, SealingChallengeId: challenge.GetChallengeId(),
	}}})
	if err != nil {
		return nil, err
	}
	result := accepted.GetResult()
	if _, err := work.ParseID(result.GetEnrollmentId()); err != nil || result.GetState() != agentwire.EnrollmentPending ||
		len(result.GetPollChallenge()) != sha256.Size || result.GetRequestExpiresAt().CheckValid() != nil ||
		result.GetTrustGeneration() != c.TrustGeneration || !bytes.Equal(result.GetDeliveryKeyId(), proof.keyID[:]) {
		return nil, errcode.AGENT001
	}
	return result, nil
}

// await polls with the node key until the operator's decision or the request's expiry.
func (e enrollment) await(ctx context.Context, intake *agentwire.EnrollmentClient, state enrollmentState, root []byte,
	key ed25519.PrivateKey, seal *ecdh.PrivateKey) error {
	poll := &agentwire.EnrollmentPoll{EnrollmentId: state.EnrollmentID, Challenge: state.PollChallenge}
	input, err := agentwire.SigningInput(poll)
	if err != nil {
		return errcode.New(errcode.AGENT001, err)
	}
	poll.Proof = ed25519.Sign(key, input)
	request := &agentwire.EnrollRequest{Input: &agentwire.EnrollRequestPoll{Poll: poll}}
	deadline := state.RequestExpiresAt.Add(e.slack)
	_, _ = fmt.Fprintf(e.output, "enrollment %s is waiting for approval\n", state.EnrollmentID)
	for {
		bounded, cancel := context.WithTimeout(ctx, enrollmentCall)
		response, err := intake.Enroll(bounded, request)
		cancel()
		if err == nil {
			result := response.GetResult()
			switch phase := result.GetState(); {
			case phase == agentwire.EnrollmentIssued:
				return e.commit(result, root, key, seal)
			case phase == agentwire.EnrollmentDenied:
				return e.abandon(state, errEnrollmentDenied)
			case phase == agentwire.EnrollmentExpired:
				return e.abandon(state, errEnrollmentExpired)
			case phase != agentwire.EnrollmentPending:
				return errcode.AGENT001
			}
		}
		if err := e.pause(ctx, deadline); err != nil {
			return err
		}
	}
}

func (e enrollment) pause(ctx context.Context, deadline time.Time) error {
	if !time.Now().Add(e.retry).Before(deadline) {
		return errEnrollmentUnknown
	}
	timer := time.NewTimer(e.retry)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return errEnrollmentInterrupted
	case <-timer.C:
		return nil
	}
}

// abandon forgets a finished request and keeps both keys, so the next token continues with the same node key.
func (e enrollment) abandon(state enrollmentState, reason error) error {
	state.EnrollmentID, state.PollChallenge, state.RequestExpiresAt = "", nil, time.Time{}
	if err := writeReturnState(e.statePath(), state); err != nil {
		return errcode.New(errcode.AGENT001, err)
	}
	return reason
}

// commit installs the certificate before the session configuration names the agent, so a crash between the two reruns the poll.
func (e enrollment) commit(result *agentwire.EnrollmentResult, root []byte, key ed25519.PrivateKey, seal *ecdh.PrivateKey) error {
	c := e.config
	keyID := sha256.Sum256(seal.PublicKey().Bytes())
	agent, err := work.ParseID(result.GetAgentId())
	if err != nil || agent == (work.ID{}) || result.GetEnrollmentGeneration() != 1 || result.GetTrustGeneration() != c.TrustGeneration ||
		!bytes.Equal(result.GetDeliveryKeyId(), keyID[:]) || result.GetCertificateExpiresAt().CheckValid() != nil {
		return errcode.AGENT001
	}
	chain, err := validateIssuedCertificate(root, key.Public().(ed25519.PublicKey), c.nodeURI(agent, 1),
		result.GetCertificateChainDer(), result.GetCertificateExpiresAt().AsTime())
	if err != nil {
		return errcode.New(errcode.AGENT001, err)
	}
	if err := installCertificate(c.Certificate, chain); err != nil {
		return errcode.New(errcode.AGENT001, err)
	}
	raw, err := config.ReadPrivate(e.path)
	if err != nil {
		return errcode.AGENT001
	}
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(raw, &fields); err != nil {
		return errcode.AGENT001
	}
	fields["AgentID"], fields["EnrollmentGeneration"] = jsontext.Value(`"`+agent.String()+`"`), jsontext.Value("1")
	if err := writeReturnState(e.path, fields); err != nil {
		return errcode.New(errcode.AGENT001, err)
	}
	_, _ = fmt.Fprintf(e.output, "enrolled as agent %s\n", agent)
	return nil
}
