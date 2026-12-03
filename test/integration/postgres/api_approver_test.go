//go:build integration

package postgres_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const approverAccount = "approver@example.test"

func totpCode(key []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:])&0x7fffffff)%1000000)
}

// planApprover is a second admin of the owner's organization. A human never approves a plan they
// created (R6AB-001), and alpha has no member API, so the row is written with the sealing the identity
// service uses.
type planApprover struct {
	id       work.ID
	totpKey  []byte
	token    string
	session  ports.HumanSession
	ctx      context.Context
	lastStep int64
}

func addPlanApprover(t *testing.T, f *apiFixture, admin *pgx.Conn, installation work.ID, identityKey []byte) *planApprover {
	t.Helper()
	a := &planApprover{id: newFixtureID(t), totpKey: make([]byte, 20)}
	rand.Read(a.totpKey)
	t.Cleanup(func() { clear(a.totpKey) })
	tag, err := admin.Exec(f.ctx, `INSERT INTO codename.users (id, installation_id, account_name, password_phc, mfa_ciphertext)
SELECT $1, installation_id, $2, password_phc, $3 FROM codename.users WHERE installation_id = $4 AND account_name = $5`,
		a.id.String(), approverAccount, sealTOTP(t, identityKey, installation, a.id, a.totpKey), installation.String(), apiAccount)
	require(t, err)
	if tag.RowsAffected() != 1 {
		t.Fatal("owner row to copy the password from is missing")
	}
	_, err = admin.Exec(f.ctx, `INSERT INTO codename.memberships (org_id, user_id, role) VALUES ($1, $2, 'admin')`,
		f.org.String(), a.id.String())
	require(t, err)
	return a
}

// sealTOTP mirrors identity.Service: AES-GCM under the installation sealing key, bound to installation and user.
func sealTOTP(t *testing.T, identityKey []byte, installation, user work.ID, key []byte) []byte {
	t.Helper()
	mac := hmac.New(sha256.New, identityKey)
	mac.Write([]byte("codename/identity/seal/v1"))
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(installation)))
	mac.Write(size[:])
	mac.Write(installation[:])
	sealing := mac.Sum(nil)
	defer clear(sealing)
	block, err := aes.NewCipher(sealing)
	require(t, err)
	aead, err := cipher.NewGCM(block)
	require(t, err)
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	return aead.Seal(nonce, nonce, key, append(append([]byte(nil), installation[:]...), user[:]...))
}

// login opens the approver's API session with the TOTP code of step; the owner's password was copied.
func (a *planApprover) login(t *testing.T, f *apiFixture, step int64) {
	t.Helper()
	var challenge server.MFAChallenge
	f.call(t, false, "POST", "/api/v1/auth/login", "", map[string]string{"account": approverAccount, "password": f.password}, 200, &challenge)
	var issued server.SessionIssued
	f.call(t, false, "POST", "/api/v1/auth/login/verify", "", map[string]string{
		"challengeToken": challenge.ChallengeToken, "totp": totpCode(a.totpKey, step),
	}, 200, &issued)
	a.token, a.lastStep = issued.SessionToken, step
}

// bind authenticates the API session in the test's identity service, which issues the approver's proofs.
func (a *planApprover) bind(t *testing.T, ctx context.Context, backend *postgres.IdentityStore, auth *identity.Service) {
	t.Helper()
	credential := secretvalue.New([]byte(a.token))
	defer credential.Destroy()
	session, err := auth.AuthenticateSession(ctx, credential)
	require(t, err)
	if work.ID(session.Subject) != a.id {
		t.Fatal("approver session belongs to another subject")
	}
	a.session = session
	a.ctx = backend.WithSession(ports.WithRequestID(ctx, model.RequestID(newFixtureID(t))), session)
}

// prove issues a step-up proof for intent one TOTP step after both the approver's last step and the
// shared clock, so neither the approver's codes nor the clock ever move back.
func (a *planApprover) prove(t *testing.T, auth *identity.Service, clock *testClock, intent ports.ActionIntent) string {
	t.Helper()
	step := max(a.lastStep, clock.now.Unix()/30) + 1
	clock.now, a.lastStep = time.Unix(step*30, 0), step
	challenge, err := auth.Begin(a.ctx, a.session, intent, nil)
	require(t, err)
	code := secretvalue.New([]byte(totpCode(a.totpKey, step)))
	defer code.Destroy()
	proof, err := auth.Verify(a.ctx, a.session, challenge.ID, code)
	require(t, err)
	defer proof.Destroy()
	var token string
	require(t, proof.Reveal(func(raw []byte) error { token = strings.TrimPrefix(string(raw), "cdn_step_"); return nil }))
	return token
}
