package identity_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestReauthenticateAndInvalidate(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	session := f.login(t)
	_, err := f.svc.Reauthenticate(f.ctx, session.Session, session.Token, secret(t, "some wrong password"), f.code(t))
	check(t, err, errcode.AUTH001)
	renewed := must(f.svc.Reauthenticate(f.ctx, session.Session, session.Token, f.password, f.code(t)))(t)
	defer renewed.Token.Destroy()
	_, err = f.svc.AuthenticateSession(f.ctx, session.Token)
	check(t, err, errcode.AUTH001)
	_, err = f.svc.AuthenticateSession(f.ctx, renewed.Token)
	check(t, err, nil)
	bump := func(id model.SubjectID) error {
		return f.store.InIdentityTx(f.ctx, work.ID{1}, func(ctx context.Context, rows identity.Rows) error {
			return f.svc.InvalidateCredentialsInTx(ctx, rows, id)
		})
	}
	check(t, bump(model.SubjectID{}), errcode.RES001)
	check(t, bump(f.subject), nil)
	_, err = f.svc.AuthenticateSession(f.ctx, renewed.Token)
	check(t, err, errcode.AUTH001)
}

func TestConfirmationCountExpiryAndConcurrentConsumption(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	human := f.login(t)
	scope := f.tenantScope(t, model.SubjectHuman, f.subject)
	spec := identity.TokenSpec{Scope: scope.Ref(), Kind: identity.TokenConfirmation, Risk: model.RiskSensitive, MaxChanges: 2}
	issued := f.issue(t, human.Session, scope, spec)
	consumer := f.tenantScope(t, model.SubjectAutomation, model.SubjectID{4})
	plan := model.ChangePlan{ID: model.PlanID{8}, Scope: scope.Ref(), Risk: model.RiskSensitive, Digest: work.Digest{5}}
	consume := func(generation work.Generation, changes int) error {
		return f.store.commit(func(rows *rows) error {
			return f.svc.ConsumeConfirmationInTx(f.ctx, tenant{scope: consumer, rows: rows}, plan, generation, changes, issued.Value)
		})
	}
	check(t, consume(8, 1), errcode.APPROVAL002)
	check(t, consume(7, 3), errcode.APPROVAL002)
	plan.Irreversible = true
	check(t, consume(7, 2), errcode.APPROVAL002)
	plan.Irreversible = false

	results := make(chan error, 2)
	for range 2 {
		go func() { results <- consume(7, 2) }()
	}
	one, two := <-results, <-results
	if one == nil {
		one, two = two, one
	}
	check(t, one, errcode.APPROVAL003)
	check(t, two, nil)
	f.clock.Advance(15 * time.Minute)
	check(t, consume(7, 2), errcode.AUTH001)
}

func (f *fixture) issue(t *testing.T, human ports.HumanSession, scope model.TenantScope, spec identity.TokenSpec) identity.IssuedToken {
	t.Helper()
	intent := must(identity.TokenIntent(spec))(t)
	proof := f.proof(t, human, intent)
	var issued identity.IssuedToken
	check(t, f.store.commit(func(rows *rows) error {
		var err error
		issued, err = f.svc.IssueTokenInTx(f.ctx, tenant{scope: scope, rows: rows}, human, spec, proof)
		return err
	}), nil)
	t.Cleanup(issued.Value.Destroy)
	return issued
}

func TestTokenRevocationRequiresBoundMFAAndAudits(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	human := f.login(t).Session
	scope := f.tenantScope(t, model.SubjectHuman, f.subject)
	spec := identity.TokenSpec{Scope: scope.Ref(), Kind: identity.TokenPAT, Permissions: []string{"applications:read"}}
	issued := f.issue(t, human, scope, spec)
	intent := must(identity.RevokeTokenIntent(scope.Ref(), issued.ID))(t)
	proof := f.proof(t, human, intent)
	revoke := func(id work.ID, proof ports.StepUpToken) error {
		return f.store.commit(func(rows *rows) error {
			return f.svc.RevokeTokenInTx(f.ctx, tenant{scope: scope, rows: rows}, human, id, proof)
		})
	}
	check(t, revoke(work.ID{9}, proof), errcode.RES001)
	record := f.store.rows.tokens[issued.ID]
	outside := record
	outside.Scope.OrganizationID = work.ID{9}
	f.store.rows.tokens[issued.ID] = outside
	check(t, revoke(issued.ID, proof), errcode.RES001)
	f.store.rows.tokens[issued.ID] = record

	otherIntent := must(identity.TokenIntent(spec))(t)
	check(t, revoke(issued.ID, f.proof(t, human, otherIntent)), errcode.AUTH003)
	f.store.rows.failAudit = true
	check(t, revoke(issued.ID, proof), errAudit)
	f.store.rows.failAudit = false
	_, err := f.svc.AuthenticateToken(f.ctx, identity.TokenPAT, issued.Value, netip.Addr{})
	check(t, err, nil)
	check(t, revoke(issued.ID, proof), nil)
	_, err = f.svc.AuthenticateToken(f.ctx, identity.TokenPAT, issued.Value, netip.Addr{})
	check(t, err, errcode.AUTH001)
	if len(f.store.rows.tokenAudit) != 2 {
		t.Fatal("issuance and revocation did not both audit")
	}
}

func TestTokenRevocationReplaysRecordedResult(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	human := f.login(t).Session
	scope := f.tenantScope(t, model.SubjectHuman, f.subject)
	spec := identity.TokenSpec{Scope: scope.Ref(), Kind: identity.TokenPAT, Permissions: []string{"applications:read"}}
	issued, live := f.issue(t, human, scope, spec), f.issue(t, human, scope, spec)
	proof := f.proof(t, human, must(identity.RevokeTokenIntent(scope.Ref(), issued.ID))(t))
	var recorded work.ID
	revoke := func(id work.ID) (identity.RevokedToken, error) {
		var result identity.RevokedToken
		err := f.store.commit(func(rows *rows) error {
			var err error
			result, err = f.svc.RevokeTokenWithMetadataInTx(f.ctx, tenant{scope: scope, rows: rows}, human, id, proof,
				func(context.Context) (work.ID, error) { return recorded, nil })
			return err
		})
		return result, err
	}
	first := must(revoke(issued.ID))(t)
	recorded = first.ID
	audits, consumed := len(f.store.rows.tokenAudit), len(f.store.rows.used)
	// A retry after the proof expired returns the recorded result without consuming MFA or auditing again.
	f.clock.Advance(2 * time.Minute)
	if replayed := must(revoke(issued.ID))(t); replayed != first || first.RevokedAt.IsZero() {
		t.Fatalf("replayed %+v, recorded %+v", replayed, first)
	}
	if len(f.store.rows.tokenAudit) != audits || len(f.store.rows.used) != consumed {
		t.Fatal("replay consumed MFA or wrote another audit record")
	}
	// A replay record must name the requested token, and that token must be revoked.
	recorded = live.ID
	_, err := revoke(issued.ID)
	check(t, err, errcode.PLATFORM001)
	_, err = revoke(live.ID)
	check(t, err, errcode.PLATFORM001)
	_, err = f.svc.AuthenticateToken(f.ctx, identity.TokenPAT, live.Value, netip.Addr{})
	check(t, err, nil)
}

func TestRevokedCredentialStaysAttributedAfterExpiry(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	human := f.login(t).Session
	scope := f.tenantScope(t, model.SubjectHuman, f.subject)
	spec := identity.TokenSpec{Scope: scope.Ref(), Kind: identity.TokenPAT, Permissions: []string{"applications:read"}}
	revokedToken, expiredToken := f.issue(t, human, scope, spec), f.issue(t, human, scope, spec)
	revokedSession, idleSession := f.login(t), f.login(t)
	check(t, f.svc.RevokeSession(f.ctx, revokedSession.Token), nil)
	check(t, f.store.rows.RevokeToken(f.ctx, revokedToken.ID, f.clock.Now()), nil)

	failure := func(err error) identity.AuthFailure {
		t.Helper()
		var failure *identity.AuthFailure
		if !errors.As(err, &failure) {
			t.Fatalf("error = %v, want an authentication failure", err)
		}
		return *failure
	}
	session := func(issued identity.IssuedSession) identity.AuthFailure {
		t.Helper()
		_, err := f.svc.AuthenticateSession(f.ctx, issued.Token)
		return failure(err)
	}
	token := func(issued identity.IssuedToken) identity.AuthFailure {
		t.Helper()
		_, err := f.svc.AuthenticateToken(f.ctx, identity.TokenPAT, issued.Value, netip.Addr{})
		return failure(err)
	}
	expired := identity.AuthFailure{Reason: "expired"}
	usedSession := identity.AuthFailure{Reason: "revoked", Credential: revokedSession.Session.ID, Subject: f.subject}
	usedToken := identity.AuthFailure{
		Reason: "revoked", Credential: revokedToken.ID, Organization: scope.Ref().OrganizationID, Subject: model.SubjectID(revokedToken.ID),
	}
	// Idle expiry, the absolute session lifetime, then the longest token lifetime.
	for _, wait := range []time.Duration{31 * time.Minute, 12 * time.Hour, 90 * 24 * time.Hour} {
		f.clock.Advance(wait)
		if got := session(revokedSession); got != usedSession {
			t.Fatalf("revoked session after %s = %+v, want %+v", wait, got, usedSession)
		}
		if got := session(idleSession); got != expired {
			t.Fatalf("unrevoked session after %s = %+v, want %+v", wait, got, expired)
		}
		if got := token(revokedToken); got != usedToken {
			t.Fatalf("revoked token after %s = %+v, want %+v", wait, got, usedToken)
		}
	}
	if got := token(expiredToken); got != expired {
		t.Fatalf("unrevoked token = %+v, want %+v", got, expired)
	}
}

func TestBootstrapExpiryAndLoginBudget(t *testing.T) {
	f := newFixture(t)
	token := must(f.svc.IssueBootstrapToken(f.ctx, f.actor))(t)
	defer token.Destroy()
	f.clock.Advance(10 * time.Minute)
	_, err := f.svc.BeginBootstrap(f.ctx, f.actor, token, f.password, "owner")
	check(t, err, errcode.AUTH001)
	account := "invalid account"
	for range 8 {
		_, err := f.svc.BeginLogin(f.ctx, account, f.password)
		check(t, err, errcode.AUTH001)
	}
	_, err = f.svc.BeginLogin(f.ctx, account, f.password)
	check(t, err, errcode.AUTH004)
	f.clock.Advance(time.Minute)
	_, err = f.svc.BeginLogin(f.ctx, account, f.password)
	check(t, err, errcode.AUTH001)
}

func TestBatchStepUpBindsWholeSet(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	human := f.login(t).Session
	scope := f.tenantScope(t, model.SubjectHuman, f.subject)
	intent := ports.ActionIntent{
		Action: "approveApprovalBatch", Resource: ports.ScopedResource{Scope: scope.Ref()}, Digest: work.Digest{1},
	}
	items := []work.Digest{{2}, {3}}
	challenge := must(f.svc.Begin(f.ctx, human, intent, items))(t)
	proof := must(f.svc.Verify(f.ctx, human, challenge.ID, f.code(t)))(t)
	defer proof.Destroy()
	use := func(intent ports.ActionIntent) error {
		return f.store.commit(func(rows *rows) error {
			_, err := f.svc.ConsumeInTx(f.ctx, tenant{scope: scope, rows: rows}, human, intent, proof)
			return err
		})
	}
	check(t, use(intent), errcode.AUTH003)
	intent.Digest = must(identity.BatchDigest(intent.Digest, items))(t)
	check(t, use(intent), nil)
}

func TestTokenConfigurationsRejectEscalation(t *testing.T) {
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, ProjectID: work.ID{3}, EnvironmentID: work.ID{4}}
	bad := []identity.TokenSpec{
		{Scope: scope, Kind: identity.TokenPAT, Permissions: []string{"human-fresh-mfa"}},
		{Scope: scope, Kind: identity.TokenCI, Application: work.ID{5}, Permissions: []string{"applications:write"}},
		{Scope: scope, Kind: identity.TokenAI, Permissions: []string{"applications:read"}, Risk: "unknown"},
		{Scope: scope, Kind: identity.TokenConfirmation, Risk: model.RiskSensitive, MaxChanges: 101},
		{Scope: scope, Kind: identity.TokenConfirmation, Risk: model.RiskDestructive, PlanDigest: work.Digest{1}},
		{Scope: scope, Kind: identity.TokenConfirmation, Risk: model.RiskChange},
		{Scope: scope, Kind: identity.TokenConfirmation, Risk: model.RiskSensitive, MaxChanges: 1, TTL: time.Hour},
	}
	for _, spec := range bad {
		_, err := identity.TokenIntent(spec)
		if !errors.Is(err, errcode.REQ006) {
			t.Fatalf("%s configuration accepted: %v", spec.Kind, err)
		}
	}
}

func TestAuditReadRequiresOrganizationWideToken(t *testing.T) {
	org := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	project := org
	project.ProjectID = work.ID{3}
	env := project
	env.EnvironmentID = work.ID{4}
	for _, kind := range []identity.TokenKind{identity.TokenPAT, identity.TokenAI} {
		spec := identity.TokenSpec{Kind: kind, Scope: org, Permissions: []string{"audit:read"}}
		_, err := identity.TokenIntent(spec)
		check(t, err, nil)
		for _, scope := range []model.ScopeRef{project, env} {
			spec.Scope = scope
			_, err := identity.TokenIntent(spec)
			check(t, err, errcode.REQ006)
		}
	}
	spec := identity.TokenSpec{Kind: identity.TokenCI, Scope: env, Application: work.ID{5}, Permissions: []string{"audit:read"}}
	_, err := identity.TokenIntent(spec)
	check(t, err, errcode.REQ006)
}

func TestStoredTOTPIntegrityFailureDoesNotConsumeLogin(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	challenge := f.beginLogin(t)
	original := f.store.rows.user.TOTPCiphertext
	f.store.rows.user.TOTPCiphertext = original[:len(original)-1]
	_, err := f.svc.FinishLogin(f.ctx, challenge, identity.TOTP, f.code(t))
	check(t, err, errcode.PLATFORM001)
	f.store.rows.user.TOTPCiphertext = append([]byte(nil), original...)
	f.store.rows.user.TOTPCiphertext[len(original)-1] ^= 1
	_, err = f.svc.FinishLogin(f.ctx, challenge, identity.TOTP, f.code(t))
	check(t, err, errcode.PLATFORM001)
	f.store.rows.user.TOTPCiphertext = original
	session := must(f.svc.FinishLogin(f.ctx, challenge, identity.TOTP, f.code(t)))(t)
	defer session.Token.Destroy()
}
