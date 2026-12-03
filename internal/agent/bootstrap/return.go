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
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/agent/session"
	"github.com/codename-dev/codename/internal/platform/config"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

var errReturnPending = errors.New("expired certificate return is pending")

type returnRequestState struct {
	PreviousCertificate work.Digest
	CSR, SealingKey     []byte
	Challenge           []byte
}

type returnedCredential struct {
	EnrollmentGeneration    uint64
	SealingKey, Certificate []byte
}

func (c sessionConfig) returnedSession() (sessionConfig, error) {
	if c.ReturnDirectory == "" {
		return c, nil
	}
	if err := checkReturnDirectory(c.ReturnDirectory); err != nil {
		return c, err
	}
	path := filepath.Join(c.ReturnDirectory, "current.json")
	var committed returnedCredential
	found, err := readReturnState(path, &committed)
	if err != nil || !found {
		return c, err
	}
	if committed.EnrollmentGeneration <= c.EnrollmentGeneration || len(committed.SealingKey) != 32 || len(committed.Certificate) == 0 {
		return c, session.ErrAuthority
	}
	c.EnrollmentGeneration = committed.EnrollmentGeneration
	c.Certificate = filepath.Join(c.ReturnDirectory, "node-"+strconv.FormatUint(c.EnrollmentGeneration, 10)+".pem")
	if _, err := os.Lstat(c.Certificate); errors.Is(err, os.ErrNotExist) {
		if err := installCertificate(c.Certificate, committed.Certificate); err != nil {
			return c, err
		}
	} else if err != nil {
		return c, err
	}
	return c, nil
}

func checkReturnDirectory(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return config.ErrPath
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return config.ErrFile
	}
	return nil
}

func readReturnState(path string, out any) (bool, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	body, err := config.ReadPrivate(path)
	if err != nil {
		return false, err
	}
	defer clear(body)
	return true, json.Unmarshal(body, out, json.RejectUnknownMembers(true))
}

func writeReturnState(path string, state any) error {
	body, err := json.Marshal(state)
	if err != nil {
		return err
	}
	defer clear(body)
	return installCertificate(path, body)
}

func (c sessionConfig) recoverExpired(ctx context.Context, current tls.Certificate, identityKey ed25519.PrivateKey) error {
	if c.EnrollmentGeneration == ^uint64(0) {
		return errcode.AGENT001
	}
	path := filepath.Join(c.ReturnDirectory, "pending.json")
	fingerprint := sha256.Sum256(current.Leaf.Raw)
	state, seal, err := c.stageReturn(path, fingerprint, identityKey)
	if err != nil {
		return errcode.New(errcode.AGENT001, err)
	}
	defer clear(state.SealingKey)
	root, digest, err := c.pinnedCA()
	if err != nil {
		return err
	}
	intake, err := agentwire.NewEnrollmentClient(c.EnrollmentAddress, root, digest)
	if err != nil {
		return errcode.New(errcode.AGENT001, err)
	}
	defer intake.CloseIdleConnections()
	identity := &agentwire.ReturnIdentity{
		InstallationId: c.InstallationID.String(), OrgId: c.OrganizationID.String(), AgentId: c.AgentID.String(),
		PreviousFingerprint: fingerprint[:], EnrollmentGeneration: c.EnrollmentGeneration, TrustGeneration: c.TrustGeneration,
	}
	bounded, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	challenge := new(agentwire.ReturnChallenge)
	if len(state.Challenge) != 0 {
		if agentwire.Decode(state.Challenge, challenge) != nil {
			return errcode.AGENT001
		}
		if response, err := c.proveReturn(bounded, intake, identity, challenge, state.CSR, seal, identityKey); err == nil {
			return c.commitReturn(current, identityKey, seal, response.GetResult())
		}
		if time.Now().Before(challenge.GetExpiresAt().AsTime()) {
			return errReturnPending
		}
	}
	response, err := intake.Return(bounded, &agentwire.ReturnRequest{Input: &agentwire.ReturnRequestIdentity{Identity: identity}})
	if err != nil || response.GetChallenge() == nil {
		return errReturnPending
	}
	challenge = response.GetChallenge()
	state.Challenge, err = agentwire.Encode(challenge)
	if err != nil {
		return errReturnPending
	}
	if err := writeReturnState(path, state); err != nil {
		return errcode.New(errcode.AGENT001, err)
	}
	response, err = c.proveReturn(bounded, intake, identity, challenge, state.CSR, seal, identityKey)
	if err != nil {
		return errReturnPending
	}
	return c.commitReturn(current, identityKey, seal, response.GetResult())
}

func (c sessionConfig) stageReturn(path string, fingerprint work.Digest, key ed25519.PrivateKey) (returnRequestState, *ecdh.PrivateKey, error) {
	var state returnRequestState
	found, err := readReturnState(path, &state)
	if err != nil {
		return state, nil, err
	}
	if found && state.PreviousCertificate == fingerprint {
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
	state = returnRequestState{PreviousCertificate: fingerprint, CSR: csr, SealingKey: seal.Bytes()}
	if err := writeReturnState(path, state); err != nil {
		return state, nil, err
	}
	request := struct {
		AgentID, TargetID                     work.ID
		EnrollmentGeneration, TrustGeneration uint64
		PreviousCertificate, CSRDigest, KeyID string
	}{
		AgentID: c.AgentID, TargetID: c.TargetID,
		EnrollmentGeneration: c.EnrollmentGeneration, TrustGeneration: c.TrustGeneration,
		PreviousCertificate: fingerprint.String(), CSRDigest: work.Digest(sha256.Sum256(csr)).String(), KeyID: work.Digest(sha256.Sum256(seal.PublicKey().Bytes())).String(),
	}
	err = writeReturnState(filepath.Join(c.ReturnDirectory, "return-request.json"), request)
	return state, seal, err
}

func (c sessionConfig) proveReturn(ctx context.Context, intake *agentwire.EnrollmentClient, identity *agentwire.ReturnIdentity,
	challenge *agentwire.ReturnChallenge, csr []byte, key *ecdh.PrivateKey, signing ed25519.PrivateKey) (*agentwire.ReturnResponse, error) {
	id, err := work.ParseID(challenge.ChallengeId)
	if err != nil || len(challenge.Nonce) != 32 || len(challenge.SealingEphemeralPublicKey) != 32 || challenge.GetExpiresAt().CheckValid() != nil {
		return nil, session.ErrAuthority
	}
	public := [32]byte(key.PublicKey().Bytes())
	digest := sha256.Sum256(public[:])
	body, err := workcodec.SealBindingSigningInput(workcodec.SealBinding{
		Mode: workcodec.SealReturn, InstallationID: c.InstallationID, OrganizationID: c.OrganizationID, TargetID: c.TargetID, AgentID: c.AgentID,
		EnrollmentGeneration: work.Generation(c.EnrollmentGeneration), TrustGeneration: work.Generation(c.TrustGeneration),
		IdentityKeyDigest: sha256.Sum256(signing.Public().(ed25519.PublicKey)), DeliveryPublicKey: public, DeliveryKeyID: digest,
		Challenge: workcodec.SealChallenge{ID: id, Nonce: [32]byte(challenge.Nonce), ExpiresAt: challenge.ExpiresAt.AsTime(),
			EphemeralPublicKey: [32]byte(challenge.SealingEphemeralPublicKey)},
	})
	if err != nil {
		return nil, err
	}
	possession, err := returnPossession(key, challenge, body)
	if err != nil {
		return nil, err
	}
	return intake.Return(ctx, &agentwire.ReturnRequest{Input: &agentwire.ReturnRequestProof{Proof: &agentwire.ReturnProof{
		Identity: identity, ChallengeId: challenge.ChallengeId, CsrDer: csr, DeliveryPublicKey: public[:],
		DeliveryKeyId: digest[:], DeliveryKeyProof: possession, DeliveryIdentitySignature: ed25519.Sign(signing, body),
	}}})
}

func returnPossession(key *ecdh.PrivateKey, challenge *agentwire.ReturnChallenge, body []byte) ([]byte, error) {
	ephemeral, err := ecdh.X25519().NewPublicKey(challenge.SealingEphemeralPublicKey)
	if err != nil {
		return nil, err
	}
	shared, err := key.ECDH(ephemeral)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	material, err := hkdf.Key(sha256.New, shared, challenge.Nonce, "codename.agent.v1/sealing-key-pop/1", sha256.Size)
	if err != nil {
		return nil, err
	}
	defer clear(material)
	hash := sha256.Sum256(body)
	mac := hmac.New(sha256.New, material)
	_, _ = mac.Write(hash[:])
	return mac.Sum(nil), nil
}

func (c sessionConfig) commitReturn(current tls.Certificate, key ed25519.PrivateKey, seal *ecdh.PrivateKey, result *agentwire.EnrollmentResult) error {
	next := c.EnrollmentGeneration + 1
	keyID := sha256.Sum256(seal.PublicKey().Bytes())
	if result == nil || result.State != agentwire.EnrollmentIssued || result.AgentId != c.AgentID.String() ||
		result.EnrollmentGeneration != next || result.TrustGeneration != c.TrustGeneration ||
		!bytes.Equal(result.DeliveryKeyId, keyID[:]) || result.GetCertificateExpiresAt().CheckValid() != nil {
		return session.ErrAuthority
	}
	uri := fmt.Sprintf("urn:codename:node:%s:%s:%s:%s:%d:%d", c.InstallationID, c.OrganizationID, c.AgentID, c.TargetID, next, c.TrustGeneration)
	pem, err := validateCertificateReplacement(current, key.Public().(ed25519.PublicKey), uri, result.CertificateChainDer, result.CertificateExpiresAt.AsTime())
	if err != nil {
		return err
	}
	return writeReturnState(filepath.Join(c.ReturnDirectory, "current.json"), returnedCredential{
		EnrollmentGeneration: next, SealingKey: seal.Bytes(), Certificate: pem,
	})
}
