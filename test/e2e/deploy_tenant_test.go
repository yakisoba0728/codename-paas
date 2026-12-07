//go:build linux && deploy && integration

package e2e

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// deployIdentity prepares credentials for a fixture user using the product's password and MFA formats. The second
// organization and its admin have no creation API. The seed leaves sessions, tokens, approvals and all deployment
// resources to the shipped API and agents.
type deployIdentity struct {
	identity.Store
	identity.Rows
	challenge identity.LoginChallenge
	bootstrap identity.BootstrapToken
}

func (i *deployIdentity) InIdentityTx(ctx context.Context, _ work.ID, run func(context.Context, identity.Rows) error) error {
	return run(ctx, i)
}

func (i *deployIdentity) AppendIdentityEvent(context.Context, audit.IdentityEvent) error { return nil }
func (i *deployIdentity) HasOwner(context.Context) (bool, error)                         { return false, nil }
func (i *deployIdentity) TrustGeneration(context.Context) (work.Generation, error)       { return 1, nil }

func (i *deployIdentity) ReplaceBootstrapToken(_ context.Context, token identity.BootstrapToken) error {
	i.bootstrap = token
	return nil
}

func (i *deployIdentity) ConsumeBootstrapToken(_ context.Context, mac work.Digest, now time.Time) (bool, error) {
	return i.bootstrap.MAC == mac && now.Before(i.bootstrap.ExpiresAt), nil
}

func (i *deployIdentity) InsertLoginChallenge(_ context.Context, challenge identity.LoginChallenge) error {
	i.challenge = challenge
	return nil
}

func (s *fullStack) deployVictim(t *testing.T) *fullStack {
	t.Helper()
	const name = "deploy-victim"
	victim := s.in(t)
	victim.org = newWorkID(t).String()
	victim.owner = s.seedHuman(t, name+"@example.test", victim.org, name)
	return victim
}

// seedHuman prepares an admin of the organization with the product's password and MFA formats and signs them in
// through the shipped API. A non-empty orgName creates the organization first.
func (s *fullStack) seedHuman(t *testing.T, account, org, orgName string) ownerAccount {
	t.Helper()
	key, err := os.ReadFile(s.apiEnv["CODENAME_IDENTITY_KEY_FILE"])
	require(t, err)
	defer clear(key)
	store := &deployIdentity{}
	root := secretvalue.New(key)
	defer root.Destroy()
	auth, err := identity.New(store, clock.Real{}, id.Random{}, s.installation, root)
	require(t, err)
	subject, err := model.NewSubject(model.SubjectID(newWorkID(t)), model.SubjectHuman)
	require(t, err)
	operator, err := model.NewInstallAction(s.installation, subject, model.InstallBootstrap)
	require(t, err)
	ctx := ports.WithRequestID(t.Context(), model.RequestID(newWorkID(t)))
	token, err := auth.IssueBootstrapToken(ctx, operator)
	require(t, err)
	defer token.Destroy()

	human := ownerAccount{password: rand.Text()}
	s.canary(account+" password", []byte(human.password))
	password := secretvalue.New([]byte(human.password))
	defer password.Destroy()
	setup, err := auth.BeginBootstrap(ctx, operator, token, password, account)
	require(t, err)
	defer setup.TOTPURI.Destroy()
	require(t, setup.TOTPURI.Reveal(func(raw []byte) error {
		uri, err := url.Parse(string(raw))
		if err != nil {
			return err
		}
		human.totpSecret = uri.Query().Get("secret")
		return nil
	}))
	s.canary(account+" TOTP key", []byte(human.totpSecret))
	totp, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(human.totpSecret)
	require(t, err)
	human.totp = &authenticator{key: totp}

	user := store.challenge.SetupUser
	plane := controlPlane{admin: s.admin, ctx: s.ctx, t: t, installation: s.installation}
	var statements []seedStatement
	if orgName != "" {
		statements = append(statements, seedStatement{"INSERT INTO codename.organizations(id, installation_id, name) VALUES($1,$2,$3)",
			[]any{org, s.installation, orgName}})
	}
	require(t, plane.execute(append(statements,
		seedStatement{`INSERT INTO codename.users(id, installation_id, account_name, password_phc, mfa_ciphertext)
VALUES($1,$2,$3,$4,$5)`, []any{work.ID(user.ID), s.installation, user.Account, user.PasswordPHC, user.TOTPCiphertext}},
		seedStatement{"INSERT INTO codename.memberships(org_id,user_id,role) VALUES($1,$2,'admin')", []any{org, work.ID(user.ID)}},
	)))

	var login struct{ ChallengeToken string }
	decode(t, s.api.call(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"account": account, "password": human.password},
		nil), http.StatusOK, account+" login", &login)
	s.canary(account+" login challenge", []byte(login.ChallengeToken))
	var session struct{ SessionToken string }
	decode(t, s.api.call(t, http.MethodPost, "/api/v1/auth/login/verify", "", map[string]string{
		"challengeToken": login.ChallengeToken, "totp": human.totp.code(t),
	}, nil), http.StatusOK, account+" login MFA", &session)
	human.session = session.SessionToken
	s.canary(account+" session", []byte(session.SessionToken))
	return human
}
