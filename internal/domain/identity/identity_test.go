package identity_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"runtime/metrics"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

type fixture struct {
	ctx        context.Context
	svc        *identity.Service
	store      *memory
	clock      *testkit.Clock
	actor      model.InstallAction
	password   secretvalue.Value
	setupToken secretvalue.Value
	key        []byte
	subject    model.SubjectID
	recovery   []secretvalue.Value
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := ports.WithRequestID(t.Context(), model.RequestID{9})
	clock := testkit.NewClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	store := newStore()
	key := secret(t, strings.Repeat("K", 32))
	principal := must(model.NewSubject(model.SubjectID{2}, model.SubjectHuman))(t)
	actor := must(model.NewInstallAction(work.ID{1}, principal, model.InstallBootstrap))(t)
	return &fixture{
		ctx: ctx, svc: must(identity.New(store, clock, id.Random{}, work.ID{1}, key))(t),
		store: store, clock: clock, actor: actor, password: secret(t, "test-only password for identity"),
	}
}

func must[T any](value T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
}

func check(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("error = %v, want %v", got, want)
	}
}

func secret(t *testing.T, text string) secretvalue.Value {
	t.Helper()
	value := secretvalue.New([]byte(text))
	t.Cleanup(value.Destroy)
	return value
}

func (f *fixture) begin(t *testing.T) identity.Setup {
	t.Helper()
	token := must(f.svc.IssueBootstrapToken(f.ctx, f.actor))(t)
	t.Cleanup(token.Destroy)
	f.setupToken = token
	setup := must(f.svc.BeginBootstrap(f.ctx, f.actor, token, f.password, "owner"))(t)
	defer setup.TOTPURI.Destroy()
	check(t, setup.TOTPURI.Reveal(func(raw []byte) error {
		uri, err := url.Parse(string(raw))
		if err != nil {
			return err
		}
		f.key, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(uri.Query().Get("secret"))
		return err
	}), nil)
	t.Cleanup(func() { clear(f.key) })
	return setup
}

func (f *fixture) finish(t *testing.T, setup identity.Setup) {
	t.Helper()
	result := must(f.svc.CompleteBootstrap(f.ctx, f.actor, f.setupToken, setup.ID, f.code(t)))(t)
	f.subject, f.recovery = result.Subject, result.RecoveryCodes
	for _, code := range f.recovery {
		t.Cleanup(code.Destroy)
	}
	f.clock.Advance(time.Minute)
}

func (f *fixture) code(t *testing.T) secretvalue.Value {
	t.Helper()
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(f.clock.Now().Unix()/30))
	h := hmac.New(sha1.New, f.key)
	_, _ = h.Write(counter[:])
	digest := h.Sum(nil)
	offset := digest[19] & 0x0f
	return secret(t, fmt.Sprintf("%06d", (binary.BigEndian.Uint32(digest[offset:])&0x7fffffff)%1_000_000))
}

func (f *fixture) beginLogin(t *testing.T) secretvalue.Value {
	t.Helper()
	challenge := must(f.svc.BeginLogin(f.ctx, "owner", f.password))(t)
	t.Cleanup(challenge.Token.Destroy)
	return challenge.Token
}

func (f *fixture) login(t *testing.T) identity.IssuedSession {
	t.Helper()
	session := must(f.svc.FinishLogin(f.ctx, f.beginLogin(t), identity.TOTP, f.code(t)))(t)
	t.Cleanup(session.Token.Destroy)
	f.clock.Advance(time.Minute)
	return session
}

func (f *fixture) tenantScope(t *testing.T, kind model.SubjectKind, subject model.SubjectID) model.TenantScope {
	t.Helper()
	principal := must(model.NewSubject(subject, kind))(t)
	ref := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{3}, ProjectID: work.ID{4}, EnvironmentID: work.ID{5}}
	return must(model.NewTenantScope(principal, work.ScopeEnvironment, ref))(t)
}

func (f *fixture) proof(t *testing.T, session ports.HumanSession, intent ports.ActionIntent) ports.StepUpToken {
	t.Helper()
	challenge := must(f.svc.Begin(f.ctx, session, intent, nil))(t)
	token := must(f.svc.Verify(f.ctx, session, challenge.ID, f.code(t)))(t)
	t.Cleanup(token.Destroy)
	f.clock.Advance(31 * time.Second)
	return token
}

func TestBootstrapLocalOneUseAndAuditRollback(t *testing.T) {
	f := newFixture(t)
	_, err := f.svc.IssueBootstrapToken(f.ctx, model.InstallAction{})
	check(t, err, errcode.AUTH002)
	setup := f.begin(t)
	_, err = f.svc.BeginBootstrap(f.ctx, f.actor, f.setupToken, f.password, "owner")
	check(t, err, errcode.AUTH001)
	_, err = f.svc.CompleteBootstrap(f.ctx, f.actor, f.setupToken, setup.ID, secret(t, "wrong"))
	check(t, err, errcode.AUTH003)

	f.store.rows.failAudit = true
	_, err = f.svc.CompleteBootstrap(f.ctx, f.actor, f.setupToken, setup.ID, f.code(t))
	check(t, err, errAudit)
	f.store.rows.failAudit = false
	f.finish(t, setup)
	_, err = f.svc.IssueBootstrapToken(f.ctx, f.actor)
	check(t, err, errcode.AUTH002)
	if len(f.recovery) != 10 || !strings.HasPrefix(f.store.rows.user.PasswordPHC, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatal("owner credentials were not installed")
	}
	assertSafeAudit(t, f)
}

func TestIdlePasswordWorkAreaIsReturned(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	f.beginLogin(t)
	samples := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/memory/classes/heap/unused:bytes"}, {Name: "/memory/classes/heap/free:bytes"},
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		metrics.Read(samples)
		var resident uint64
		for _, sample := range samples {
			resident += sample.Value.Uint64()
		}
		if resident < 64<<20 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("heap keeps %d bytes after Argon2id derivations went idle", resident)
		}
	}
}

func assertSafeAudit(t *testing.T, f *fixture) {
	t.Helper()
	data := must(json.Marshal(f.store.rows.audit))(t)
	text := string(data)
	for _, canary := range []string{"test-only", "owner", "otpauth", "cdn_", "argon2id"} {
		if strings.Contains(text, canary) {
			t.Fatalf("audit contains credential data %q", canary)
		}
	}
}

func TestSessionRotationExpiryAndRecoveryRevocation(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	_, err := f.svc.BeginLogin(f.ctx, "missing", f.password)
	check(t, err, errcode.AUTH001)
	_, err = f.svc.BeginLogin(f.ctx, "owner", secret(t, "another invalid password"))
	check(t, err, errcode.AUTH001)
	first := f.login(t)
	rotated := must(f.svc.RotateSession(f.ctx, first.Token))(t)
	defer rotated.Token.Destroy()
	_, err = f.svc.AuthenticateSession(f.ctx, first.Token)
	check(t, err, errcode.AUTH001)
	if rotated.Session.ID == first.Session.ID || rotated.Session.ExpiresAt != first.Session.ExpiresAt {
		t.Fatal("session rotation changed the absolute lifetime or reused the identifier")
	}
	assertRecovery(t, f, rotated)
}

func assertRecovery(t *testing.T, f *fixture, old identity.IssuedSession) {
	t.Helper()
	recovered := must(f.svc.FinishLogin(f.ctx, f.beginLogin(t), identity.RecoveryCode, f.recovery[0]))(t)
	defer recovered.Token.Destroy()
	_, err := f.svc.AuthenticateSession(f.ctx, old.Token)
	check(t, err, errcode.AUTH001)
	challenge := f.beginLogin(t)
	_, err = f.svc.FinishLogin(f.ctx, challenge, identity.RecoveryCode, f.recovery[0])
	check(t, err, errcode.AUTH003)
	check(t, f.svc.RevokeSession(f.ctx, recovered.Token), nil)
	_, err = f.svc.AuthenticateSession(f.ctx, recovered.Token)
	check(t, err, errcode.AUTH001)
	f.clock.Advance(5 * time.Minute)
	_, err = f.svc.FinishLogin(f.ctx, challenge, identity.TOTP, f.code(t))
	check(t, err, errcode.AUTH001)
	idle := f.login(t)
	f.clock.Advance(29 * time.Minute)
	_, err = f.svc.AuthenticateSession(f.ctx, idle.Token)
	check(t, err, errcode.AUTH001)
}

func TestStepUpConcurrentVerificationAndUse(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	issued := f.login(t)
	scope := f.tenantScope(t, model.SubjectHuman, f.subject)
	intent := ports.ActionIntent{
		Action: "enableAI", Resource: ports.ScopedResource{Scope: scope.Ref(), Resource: work.ResourceRef{ID: work.ID{3}}},
		Digest: work.Digest{8},
	}
	proof := verifyConcurrently(t, f, issued.Session, intent)
	use := func(intent ports.ActionIntent) error {
		return f.store.commit(func(rows *rows) error {
			_, err := f.svc.ConsumeInTx(f.ctx, tenant{scope: scope, rows: rows}, issued.Session, intent, proof)
			return err
		})
	}
	changed := intent
	changed.Digest[0]++
	check(t, use(changed), errcode.AUTH003)
	check(t, use(intent), nil)
	check(t, use(intent), errcode.AUTH003)

	f.clock.Advance(time.Minute)
	proof = f.proof(t, issued.Session, intent)
	f.clock.Advance(59 * time.Second)
	check(t, use(intent), errcode.AUTH003)
}

func verifyConcurrently(t *testing.T, f *fixture, session ports.HumanSession, intent ports.ActionIntent) ports.StepUpToken {
	t.Helper()
	type result struct {
		proof ports.StepUpToken
		err   error
	}
	results := make(chan result, 2)
	code := f.code(t)
	start := make(chan struct{})
	for range 2 {
		challenge := must(f.svc.Begin(f.ctx, session, intent, nil))(t)
		go func() {
			<-start
			proof, err := f.svc.Verify(f.ctx, session, challenge.ID, code)
			results <- result{proof, err}
		}()
	}
	close(start)
	var proof ports.StepUpToken
	wins := 0
	for range 2 {
		response := <-results
		if response.err == nil {
			wins++
			proof = response.proof
			t.Cleanup(proof.Destroy)
		} else {
			check(t, response.err, errcode.AUTH003)
		}
	}
	if wins != 1 {
		t.Fatalf("MFA accepts = %d, want 1", wins)
	}
	return proof
}

func TestPurposeTokenBindingAndTrustRevocation(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	session := f.login(t).Session
	scope := f.tenantScope(t, model.SubjectHuman, f.subject)
	spec := identity.TokenSpec{
		Scope: scope.Ref(), Kind: identity.TokenAI, Permissions: []string{"applications:read"},
		IPs: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	}
	intent := must(identity.TokenIntent(spec))(t)
	proof := f.proof(t, session, intent)
	var issued identity.IssuedToken
	issue := func(spec identity.TokenSpec) error {
		return f.store.commit(func(rows *rows) error {
			var err error
			issued, err = f.svc.IssueTokenInTx(f.ctx, tenant{scope: scope, rows: rows}, session, spec, proof)
			return err
		})
	}
	spec.TTL = time.Hour
	check(t, issue(spec), errcode.AUTH003)
	spec.TTL = 0
	check(t, issue(spec), nil)
	value := issued.Value
	defer value.Destroy()
	check(t, issue(spec), errcode.AUTH003)
	assertToken(t, f, value)
}

func assertToken(t *testing.T, f *fixture, value secretvalue.Value) {
	t.Helper()
	ip := netip.MustParseAddr("192.0.2.7")
	token := must(f.svc.AuthenticateToken(f.ctx, identity.TokenAI, value, ip))(t)
	if token.Risk != model.RiskRead || token.Principal.Kind() != model.SubjectAutomation {
		t.Fatal("AI credential is missing the default restrictions")
	}
	_, err := f.svc.AuthenticateToken(f.ctx, identity.TokenPAT, value, ip)
	check(t, err, errcode.AUTH001)
	_, err = f.svc.AuthenticateToken(f.ctx, identity.TokenAI, value, netip.MustParseAddr("198.51.100.7"))
	check(t, err, errcode.AUTH001)
	f.store.rows.generation++
	_, err = f.svc.AuthenticateToken(f.ctx, identity.TokenAI, value, ip)
	check(t, err, errcode.AUTH001)
}
