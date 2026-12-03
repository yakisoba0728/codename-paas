package identity_test

// R1V adversarial checks (IR-1 independent verification).

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// 고정 1분 창 경계에서 한 계정에 2초 안에 16회 시도가 가능하다.
func TestLoginBudgetAcrossMinuteBoundary(t *testing.T) {
	f := newFixture(t)
	f.clock.Advance(time.Duration(59-f.clock.Now().Second()) * time.Second)
	allowed := 0
	for range 8 {
		login, err := f.svc.BeginLogin(f.ctx, "owner", f.password)
		login.Token.Destroy()
		if errcode.Of(err) != errcode.AUTH004 {
			check(t, err, errcode.AUTH001)
			allowed++
		}
	}
	f.clock.Advance(time.Second)
	for range 8 {
		login, err := f.svc.BeginLogin(f.ctx, "owner", f.password)
		login.Token.Destroy()
		if errcode.Of(err) != errcode.AUTH004 {
			check(t, err, errcode.AUTH001)
			allowed++
		}
	}
	t.Logf("password attempts accepted for one account within 1s across the window boundary: %d", allowed)
	if allowed != 8 {
		t.Fatalf("rolling account budget allowed %d attempts", allowed)
	}
}

func TestIdentityUsesPortRequestID(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	f.clock.Advance(time.Minute)
	ctx := ports.WithRequestID(t.Context(), model.RequestID{7})
	login := must(f.svc.BeginLogin(ctx, "owner", f.password))(t)
	defer login.Token.Destroy()
	event := f.store.rows.audit[len(f.store.rows.audit)-1]
	if event.RequestID != (model.RequestID{7}) {
		t.Fatalf("audit request ID = %x", event.RequestID)
	}
}

// 같은 TOTP 코드를 로그인과 동작별 MFA에 다시 쓸 수 없어야 한다.
func TestR1V_TOTPReuseAcrossLoginAndStepUp(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	code := f.code(t)
	session := must(f.svc.FinishLogin(f.ctx, f.beginLogin(t), identity.TOTP, code))(t)
	t.Cleanup(session.Token.Destroy)
	scope := f.tenantScope(t, model.SubjectHuman, f.subject)
	intent := ports.ActionIntent{
		Action: "enableAI", Resource: ports.ScopedResource{Scope: scope.Ref(), Resource: work.ResourceRef{ID: work.ID{3}}},
		Digest: work.Digest{9},
	}
	challenge := must(f.svc.Begin(f.ctx, session.Session, intent, nil))(t)
	_, err := f.svc.Verify(f.ctx, session.Session, challenge.ID, code)
	if err == nil {
		t.Fatal("the login TOTP code was accepted again for a step-up proof")
	}
	// 이전 창의 코드도 거부되어야 한다.
	old := r1vCodeAt(t, f, f.clock.Now().Add(-30*time.Second))
	_, err = f.svc.Verify(f.ctx, session.Session, challenge.ID, old)
	if err == nil {
		t.Fatal("an older TOTP step was accepted after a newer one")
	}
}

// 다른 세션이 만든 동작별 MFA 증명은 쓸 수 없어야 한다.
func TestR1V_StepUpProofIsSessionBound(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	first := f.login(t)
	second := f.login(t)
	scope := f.tenantScope(t, model.SubjectHuman, f.subject)
	intent := ports.ActionIntent{
		Action: "enableAI", Resource: ports.ScopedResource{Scope: scope.Ref(), Resource: work.ResourceRef{ID: work.ID{3}}},
		Digest: work.Digest{10},
	}
	proof := f.proof(t, first.Session, intent)
	err := f.store.commit(func(rows *rows) error {
		_, err := f.svc.ConsumeInTx(f.ctx, tenant{scope: scope, rows: rows}, second.Session, intent, proof)
		return err
	})
	check(t, err, errcode.AUTH003)
	err = f.store.commit(func(rows *rows) error {
		_, err := f.svc.ConsumeInTx(f.ctx, tenant{scope: scope, rows: rows}, first.Session, intent, proof)
		return err
	})
	check(t, err, nil)
	// 로그인 challenge 토큰은 한 번만 쓸 수 있어야 한다(세션 고정 방지).
	challenge := f.beginLogin(t)
	session := must(f.svc.FinishLogin(f.ctx, challenge, identity.TOTP, f.code(t)))(t)
	t.Cleanup(session.Token.Destroy)
	f.clock.Advance(31 * time.Second)
	_, err = f.svc.FinishLogin(f.ctx, challenge, identity.TOTP, f.code(t))
	check(t, err, errcode.AUTH001)
}

func r1vCodeAt(t *testing.T, f *fixture, when time.Time) secretvalue.Value {
	t.Helper()
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(when.Unix()/30))
	h := hmac.New(sha1.New, f.key)
	_, _ = h.Write(counter[:])
	digest := h.Sum(nil)
	offset := digest[19] & 0x0f
	return secret(t, fmt.Sprintf("%06d", (binary.BigEndian.Uint32(digest[offset:])&0x7fffffff)%1_000_000))
}

func TestLoginFactorBudgetFollowsUserAcrossChallenges(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	first, second := f.beginLogin(t), f.beginLogin(t)
	bad := secret(t, "invalid")
	for range 8 {
		_, err := f.svc.FinishLogin(f.ctx, first, identity.TOTP, bad)
		check(t, err, errcode.AUTH003)
	}
	_, err := f.svc.FinishLogin(f.ctx, second, identity.TOTP, f.code(t))
	check(t, err, errcode.AUTH004)
	f.clock.Advance(time.Minute)
	session := must(f.svc.FinishLogin(f.ctx, second, identity.TOTP, f.code(t)))(t)
	session.Token.Destroy()
}

func TestSessionMFABudgets(t *testing.T) {
	f := newFixture(t)
	f.finish(t, f.begin(t))
	first, second := f.login(t), f.login(t)
	scope := f.tenantScope(t, model.SubjectHuman, f.subject)
	intent := ports.ActionIntent{
		Action: "enableAI", Resource: ports.ScopedResource{Scope: scope.Ref()}, Digest: work.Digest{1},
	}
	bad := secret(t, "invalid")
	t.Run("step-up start", func(t *testing.T) {
		for range 8 {
			_, err := f.svc.Begin(f.ctx, first.Session, intent, nil)
			check(t, err, nil)
		}
		_, err := f.svc.Begin(f.ctx, first.Session, intent, nil)
		check(t, err, errcode.AUTH004)
		_, err = f.svc.Begin(f.ctx, second.Session, intent, nil)
		check(t, err, nil)
	})
	f.clock.Advance(time.Minute)
	t.Run("step-up verify", func(t *testing.T) {
		challenge := must(f.svc.Begin(f.ctx, first.Session, intent, nil))(t)
		secondChallenge := must(f.svc.Begin(f.ctx, second.Session, intent, nil))(t)
		for range 7 {
			_, err := f.svc.Verify(f.ctx, first.Session, challenge.ID, bad)
			check(t, err, errcode.AUTH003)
		}
		_, err := f.svc.Verify(f.ctx, first.Session, challenge.ID, f.code(t))
		check(t, err, errcode.AUTH004)
		proof := must(f.svc.Verify(f.ctx, second.Session, secondChallenge.ID, f.code(t)))(t)
		proof.Destroy()
	})
	f.clock.Advance(time.Minute)
	t.Run("reauthentication", func(t *testing.T) {
		for range 8 {
			_, err := f.svc.Reauthenticate(f.ctx, first.Session, first.Token, bad, bad)
			check(t, err, errcode.AUTH001)
		}
		_, err := f.svc.Reauthenticate(f.ctx, first.Session, first.Token, f.password, f.code(t))
		check(t, err, errcode.AUTH004)
		rotated := must(f.svc.Reauthenticate(f.ctx, second.Session, second.Token, f.password, f.code(t)))(t)
		rotated.Token.Destroy()
	})
}

func TestOwnerCanLogInFromUnthrottledSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.finish(t, f.begin(t))
		bad := secret(t, "invalid")
		other := netip.MustParseAddr("192.0.2.1")
		for range 8 {
			_, err := f.svc.BeginLoginFrom(f.ctx, "owner", bad, other)
			check(t, err, errcode.AUTH001)
		}
		owner := netip.MustParseAddr("192.0.2.2")
		challenge := must(f.svc.BeginLoginFrom(f.ctx, "owner", f.password, owner))(t)
		defer challenge.Token.Destroy()
		session := must(f.svc.FinishLogin(f.ctx, challenge.Token, identity.TOTP, f.code(t)))(t)
		session.Token.Destroy()
	})
}
