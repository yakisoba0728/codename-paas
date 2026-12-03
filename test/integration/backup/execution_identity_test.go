//go:build integration && linux

package backup_test

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

const recoveryAdminAccount = "restore-admin"

type recoveryAdminClock struct {
	clock.Real
	current time.Time
}

func (c *recoveryAdminClock) Now() time.Time { return c.current }

type recoveryAdministrator struct {
	backend  *postgres.IdentityStore
	auth     *identity.Service
	clock    *recoveryAdminClock
	password secretvalue.Value
	totp     []byte
	key      [32]byte
	admin    *pgx.Conn
}

func bootstrapRecoveryAdministrator(t *testing.T, ctx context.Context, admin *pgx.Conn, api, root *postgres.Store) recoveryAdministrator {
	t.Helper()
	var random [32]byte
	_, err := rand.Read(random[:])
	must(t, err)
	key := secretvalue.New(random[:])
	t.Cleanup(func() { clear(random[:]) })
	defer key.Destroy()
	backend, err := postgres.NewIdentityStore(api, installation, key)
	must(t, err)
	setup, err := postgres.NewIdentityStore(root, installation, key)
	must(t, err)
	timer := &recoveryAdminClock{current: time.Now().Add(-time.Minute)}
	auth, err := identity.New(backend, timer, id.Random{}, installation, key)
	must(t, err)
	issuer, err := identity.New(setup, timer, id.Random{}, installation, key)
	must(t, err)
	principal, err := model.NewSubject(model.SubjectID(installation), model.SubjectHuman)
	must(t, err)
	operator, err := model.NewInstallAction(installation, principal, model.InstallBootstrap)
	must(t, err)
	token, err := issuer.IssueBootstrapToken(ctx, operator)
	must(t, err)
	defer token.Destroy()
	password := secretvalue.New([]byte(rand.Text()))
	t.Cleanup(password.Destroy)
	pending, err := auth.BeginBootstrap(ctx, operator, token, password, recoveryAdminAccount)
	must(t, err)
	defer pending.TOTPURI.Destroy()
	var totp []byte
	must(t, pending.TOTPURI.Reveal(func(raw []byte) error {
		uri, err := url.Parse(string(raw))
		if err != nil {
			return err
		}
		totp, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(uri.Query().Get("secret"))
		return err
	}))
	t.Cleanup(func() { clear(totp) })
	evidence := recoveryAdminTOTP(totp, timer.current)
	defer evidence.Destroy()
	result, err := auth.CompleteBootstrap(ctx, operator, token, pending.ID, evidence)
	must(t, err)
	for _, code := range result.RecoveryCodes {
		code.Destroy()
	}
	_, err = admin.Exec(ctx, `INSERT INTO codename.memberships(org_id,user_id,role) VALUES ($1,$2,'admin')`, restoreOrg, work.ID(result.Subject))
	must(t, err)
	return recoveryAdministrator{backend: backend, auth: auth, clock: timer, password: password, totp: totp, key: random, admin: admin}
}

func (a recoveryAdministrator) login(t *testing.T, ctx context.Context) ports.HumanSession {
	t.Helper()
	issued := a.loginAt(t, ctx, time.Now())
	defer issued.Token.Destroy()
	return issued.Session
}

func (a recoveryAdministrator) loginAt(t *testing.T, ctx context.Context, at time.Time) identity.IssuedSession {
	t.Helper()
	a.clock.current = at.UTC().Truncate(time.Microsecond)
	challenge, err := a.auth.BeginLogin(ctx, recoveryAdminAccount, a.password)
	must(t, err)
	defer challenge.Token.Destroy()
	evidence := recoveryAdminTOTP(a.totp, a.clock.current)
	defer evidence.Destroy()
	issued, err := a.auth.FinishLogin(ctx, challenge.Token, identity.TOTP, evidence)
	must(t, err)
	return issued
}

func (a recoveryAdministrator) approveNode(t *testing.T, ctx context.Context, session ports.HumanSession, request ports.RecoveryNodeRequest) {
	t.Helper()
	actor, err := model.NewSubject(session.Subject, model.SubjectHuman)
	must(t, err)
	scope, err := model.NewTenantScope(actor, work.ScopeOrganization, model.ScopeRef{InstallationID: installation, OrganizationID: request.Organization})
	must(t, err)
	var fingerprint []byte
	must(t, a.admin.QueryRow(ctx, `SELECT csr_fingerprint FROM codename.enrollments WHERE org_id=$1 AND id=$2`, request.Organization,
		request.Enrollment).Scan(&fingerprint))
	digest := trust.EnrollmentApprovalDigest(request.Enrollment, request.Organization, work.Digest(fingerprint), work.ID{})
	intent := ports.ActionIntent{Action: "approveEnrollment", Digest: digest,
		Resource: ports.ScopedResource{Scope: scope.Ref(), Resource: work.ResourceRef{ID: request.Enrollment}}}
	a.clock.current = a.clock.current.Add(30 * time.Second)
	ctx = a.backend.WithSession(ctx, session)
	challenge, err := a.auth.Begin(ctx, session, intent, nil)
	if err != nil {
		t.Fatalf("begin recovery enrollment MFA: %v", err)
	}
	evidence := recoveryAdminTOTP(a.totp, a.clock.current)
	defer evidence.Destroy()
	proof, err := a.auth.Verify(ctx, session, challenge.ID, evidence)
	if err != nil {
		t.Fatalf("verify recovery enrollment MFA: %v", err)
	}
	defer proof.Destroy()
	approved, err := a.backend.ApproveEnrollment(ctx, scope, a.auth, ports.EnrollmentDecision{
		ID: request.Enrollment, BaseGeneration: 1, Fingerprint: work.Digest(fingerprint), RequestDigest: sha256.Sum256(fingerprint), Intent: digest,
		IdempotencyKey: "restore-fixture-approve-" + request.Enrollment.String(), Session: session, Proof: proof})
	if err != nil {
		t.Fatalf("approve recovery enrollment: %v", err)
	}
	if approved.Phase != "Approved" {
		t.Fatalf("recovery enrollment remained %s after MFA approval", approved.Phase)
	}
}

func recoveryAdminTOTP(key []byte, now time.Time) secretvalue.Value {
	mac := hmac.New(sha1.New, key) // TOTP uses the provisioned RFC 6238 SHA-1 profile.
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(now.Unix()/30)))
	hash := mac.Sum(nil)
	offset := hash[len(hash)-1] & 15
	code := binary.BigEndian.Uint32(hash[offset:offset+4]) & 0x7fffffff
	return secretvalue.New(fmt.Appendf(nil, "%06d", code%1000000))
}
