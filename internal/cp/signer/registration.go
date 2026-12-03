package signer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

const tokenPrefix = "cdn_et_"

type Clock interface {
	Now() time.Time
}

type Authority interface {
	Issue(ports.PeerIdentity, work.Generation, work.Generation, [32]byte, time.Time, time.Time) (ports.Certificate, work.Digest, error)
}

type RegistrationLookup struct {
	EnrollmentID work.ID
	Approval     ports.EnrollmentRef
	Agent        ports.PeerIdentity
}

// RegistrationStore locks the token, challenge and identity rows selected by the
// lookup, and serializes installation trust, session and revocation checks with changes.
type RegistrationStore interface {
	InRegistration(context.Context, RegistrationLookup, func(context.Context, RegistrationTx) error) error
}

type RegistrationTx interface {
	Installation(context.Context) (trust.InstallState, error)
	Token(context.Context) (trust.Token, error)
	// ApprovedRequest joins the API approval to consumed MFA and the signer-verified request.
	ApprovedRequest(context.Context) (trust.Approval, trust.Request, error)
	ApprovedReturn(context.Context, ports.EnrollmentRef) (trust.Approval, error)
	// ApprovedRotation joins the scoped R1-B approval slot to the human principal
	// and consumed, action-bound step-up proof in the locked transaction.
	ApprovedRotation(context.Context, work.ID) (trust.RotationApproval, error)
	SealingKeyUsed(context.Context, work.Digest) (bool, error)
	Identity(context.Context) (trust.Writer, trust.Identity, error)
	// CurrentReportSession returns the active signer-owned session for the locked identity.
	CurrentReportSession(context.Context) (ReportSession, error)
	// EnrollmentStatus reads the accepted request and its public outcome in the same transaction.
	EnrollmentStatus(context.Context) (trust.Request, EnrollmentStatus, error)
	Challenge(context.Context, work.ID) (Challenge, error)
	PutChallenge(context.Context, Challenge) error
	// AcceptEnrollment consumes the token and challenge and records the verified request.
	AcceptEnrollment(context.Context, trust.Request, work.ID) error
	// SaveIdentity inserts only if the agent is absent for first issuance. It
	// consumes any issuance approval. For a replacement it atomically retires
	// the old seal, consumes the challenge and bound approval, and records the
	// replacement result with the consumed challenge for authenticated retries.
	SaveIdentity(context.Context, trust.Identity, *trust.Seal, *ReplacementResult) error
	// RecordRenewal saves the pending/active certificates and their audit event in one commit.
	RecordRenewal(context.Context, trust.Identity, RenewalEvent) error
}

type EnrollmentLocator interface {
	LocateEnrollment(context.Context, secretvalue.Value) (work.ID, error)
}

type Registry struct {
	locator      EnrollmentLocator
	store        RegistrationStore
	ca           Authority
	clock        Clock
	ids          ports.IDSource
	challengeKey [32]byte
}

func NewRegistry(store RegistrationStore, locator EnrollmentLocator, ca Authority, clock Clock, ids ports.IDSource, challengeKey [32]byte) (*Registry, error) {
	if store == nil || locator == nil || ca == nil || clock == nil || ids == nil || challengeKey == ([32]byte{}) {
		return nil, trust.ErrDenied
	}
	return &Registry{store: store, locator: locator, ca: ca, clock: clock, ids: ids, challengeKey: challengeKey}, nil
}

var _ ports.NodeIssuer = (*Registry)(nil)

type EnrollmentTokens struct {
	clock Clock
	key   [32]byte
}

func NewEnrollmentTokens(clock Clock, key [32]byte) (*EnrollmentTokens, error) {
	if clock == nil || key == ([32]byte{}) {
		return nil, trust.ErrDenied
	}
	return &EnrollmentTokens{clock: clock, key: key}, nil
}

// Mint returns the credential once; the API stores only its MAC and scope.
func (r *EnrollmentTokens) Mint(id work.ID, scope trust.EnrollmentScope) (secretvalue.Value, work.Digest, trust.Token, error) {
	if id == (work.ID{}) || !scope.Matches(scope) {
		return secretvalue.Value{}, work.Digest{}, trust.Token{}, trust.ErrDenied
	}
	value, mac, err := r.MintCredential()
	if err != nil {
		return secretvalue.Value{}, work.Digest{}, trust.Token{}, err
	}
	now := r.clock.Now()
	scope.Roles = slices.Clone(scope.Roles)
	row := trust.Token{Writer: trust.API, EnrollmentID: id, Scope: scope, IssuedAt: now, ExpiresAt: now.Add(trust.TokenLifetime)}
	return value, mac, row, nil
}

func (r *EnrollmentTokens) MintCredential() (secretvalue.Value, work.Digest, error) {
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return secretvalue.Value{}, work.Digest{}, err
	}
	defer clear(random[:])
	data := base64.RawURLEncoding.AppendEncode([]byte(tokenPrefix), random[:])
	defer clear(data)
	return secretvalue.New(data), mac256(r.key[:], data), nil
}

func (r *EnrollmentTokens) LookupMAC(token secretvalue.Value) (work.Digest, error) {
	var mac work.Digest
	err := token.Reveal(func(raw []byte) error {
		if !validToken(raw) {
			return trust.ErrDenied
		}
		mac = mac256(r.key[:], raw)
		return nil
	})
	return mac, err
}

type Enrollment struct {
	Scope trust.EnrollmentScope
	Token secretvalue.Value
	CSR   []byte
}

func (r *Registry) BeginEnrollment(ctx context.Context, input Enrollment) (workcodec.SealChallenge, error) {
	var result workcodec.SealChallenge
	err := r.withEnrollment(ctx, input, func(ctx context.Context, tx RegistrationTx, token trust.Token, expected Challenge, _ time.Time) error {
		var err error
		result, err = r.beginSeal(ctx, tx, expected, token.ExpiresAt)
		return err
	})
	if err != nil {
		return workcodec.SealChallenge{}, err
	}
	return result, nil
}

func (r *Registry) AcceptEnrollment(ctx context.Context, input Enrollment, challengeID work.ID, proof SealProof) (EnrollmentReceipt, error) {
	var result EnrollmentReceipt
	err := r.withEnrollment(ctx, input, func(ctx context.Context, tx RegistrationTx, token trust.Token, expected Challenge, now time.Time) error {
		seal, err := r.verifySeal(ctx, tx, expected, challengeID, proof, now)
		if err != nil {
			return err
		}
		request := trust.Request{
			Writer: trust.Signer, ID: token.EnrollmentID, Scope: token.Scope, CSRDigest: expected.CSRDigest,
			IdentityKey: expected.IdentityKey, Seal: seal, ExpiresAt: token.ExpiresAt,
		}
		if err := tx.AcceptEnrollment(ctx, request, challengeID); err != nil {
			return err
		}
		result = r.enrollmentReceipt(request)
		return nil
	})
	if err != nil {
		return EnrollmentReceipt{}, err
	}
	return result, nil
}

func (r *Registry) withEnrollment(ctx context.Context, input Enrollment, run func(context.Context, RegistrationTx, trust.Token, Challenge, time.Time) error) error {
	key, csrDigest, err := readCSR(input.CSR)
	if err != nil {
		return err
	}
	id, err := r.locator.LocateEnrollment(ctx, input.Token)
	if err != nil {
		return err
	}
	if id == (work.ID{}) {
		return trust.ErrDenied
	}
	var tokenDigest work.Digest
	if err := input.Token.Reveal(func(raw []byte) error {
		tokenDigest = sha256.Sum256(raw)
		return nil
	}); err != nil {
		return err
	}
	return r.store.InRegistration(ctx, RegistrationLookup{EnrollmentID: id}, func(ctx context.Context, tx RegistrationTx) error {
		token, err := tx.Token(ctx)
		if err != nil {
			return err
		}
		now := r.clock.Now()
		if token.EnrollmentID != id || !token.Allows(input.Scope, now) {
			return trust.ErrDenied
		}
		if err := checkInstallation(ctx, tx, input.Scope.TrustGeneration); err != nil {
			return err
		}
		return run(ctx, tx, token, Challenge{
			Mode: workcodec.SealEnroll, Scope: token.Scope,
			EnrollmentID: token.EnrollmentID, TokenDigest: tokenDigest,
			CSRDigest: csrDigest, IdentityKey: key,
		}, now)
	})
}

func validToken(raw []byte) bool {
	var decoded [32]byte
	defer clear(decoded[:])
	if len(raw) != len(tokenPrefix)+base64.RawURLEncoding.EncodedLen(len(decoded)) || string(raw[:len(tokenPrefix)]) != tokenPrefix {
		return false
	}
	n, err := base64.RawURLEncoding.Strict().Decode(decoded[:], raw[len(tokenPrefix):])
	return err == nil && n == len(decoded)
}

func readCSR(der []byte) ([32]byte, work.Digest, error) {
	if len(der) == 0 || len(der) > 8192 {
		return [32]byte{}, work.Digest{}, trust.ErrDenied
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.SignatureAlgorithm != x509.PureEd25519 || csr.CheckSignature() != nil {
		return [32]byte{}, work.Digest{}, trust.ErrDenied
	}
	public, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok || len(public) != ed25519.PublicKeySize {
		return [32]byte{}, work.Digest{}, trust.ErrDenied
	}
	return [32]byte(public), sha256.Sum256(der), nil
}

func checkInstallation(ctx context.Context, tx RegistrationTx, expected work.Generation) error {
	state, err := tx.Installation(ctx)
	if err != nil {
		return err
	}
	return state.Check(expected)
}
