package postgres

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

var errRollback = errors.New("roll back the probe")

// UP-F-11 (R6DV-010, R6DRO-013): while a failed upgrade holds installation
// writes, the API keeps only the writes that narrow access. Every identity row
// method is either a read or listed here, and each write is called under the hold.
func TestUPF11WriteHoldAllowlist(t *testing.T) {
	ctx, api := openFixture(t, API)
	_, recovery := openFixture(t, Recovery)
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	installation := scopeA.Ref().InstallationID
	hold := func(ctx context.Context, locked bool) {
		_, err := admin.Exec(ctx, "UPDATE codename.installations SET upgrade_failed_locked=$1 WHERE id=$2", locked, postgresID(installation))
		requireOK(t, err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		hold(cleanup, false)
		requireOK(t, admin.Close(cleanup))
	})
	hold(ctx, true)
	key := secretvalue.New(make([]byte, 32))
	defer key.Destroy()
	identities := map[Role]*IdentityStore{}
	for role, store := range map[Role]*Store{API: api, Recovery: recovery} {
		identities[role], err = NewIdentityStore(store, installation, key)
		requireOK(t, err)
	}
	now := time.Now()
	reads := []string{"ConfirmationByMAC", "HasOwner", "LoginChallenge", "Session", "SessionByMAC", "SetupChallenge",
		"StepUp", "StepUpByMAC", "TokenByMAC", "TokenForRevoke", "TokenGrant", "TrustGeneration", "User", "UserByName"}
	writes := map[string]struct {
		refused, tenant bool
		role            Role
		call            func(*identityRows) error
	}{
		"CreateOwner":                      {true, false, API, func(r *identityRows) error { return r.CreateOwner(ctx, identity.User{}, nil) }},
		"UpdateUser":                       {false, false, API, raiseTOTPStep(ctx, func(*identity.User) {})},
		"UpdateUser/credential generation": {true, false, API, raiseTOTPStep(ctx, func(u *identity.User) { u.CredentialGeneration++ })},
		"UpdateUser/disabled":              {true, false, API, raiseTOTPStep(ctx, func(u *identity.User) { u.Disabled = true })},
		"UpdateUser/password":              {true, false, API, raiseTOTPStep(ctx, func(u *identity.User) { u.PasswordPHC += "-changed" })},
		"ReplaceBootstrapToken":            {true, false, Recovery, func(r *identityRows) error { return r.ReplaceBootstrapToken(ctx, identity.BootstrapToken{}) }},
		"ConsumeBootstrapToken": {true, false, API, func(r *identityRows) error {
			_, err := r.ConsumeBootstrapToken(ctx, work.Digest{}, now)
			return err
		}},
		"InsertLoginChallenge": {true, false, API, func(r *identityRows) error { return r.InsertLoginChallenge(ctx, identity.LoginChallenge{}) }},
		"ConsumeRecoveryCode": {true, false, API, func(r *identityRows) error {
			_, err := r.ConsumeRecoveryCode(ctx, model.SubjectID{}, work.Digest{}, now)
			return err
		}},
		"InsertSession": {true, false, API, func(r *identityRows) error { return r.InsertSession(ctx, identity.Session{}) }},
		"InsertToken":   {true, true, API, func(r *identityRows) error { return r.InsertToken(ctx, identity.TokenRecord{}) }},
		"ConsumeConfirmation": {true, true, API, func(r *identityRows) error {
			_, err := r.ConsumeConfirmation(ctx, work.ID{}, model.PlanID{}, now)
			return err
		}},
		"UpdateSession": {false, false, API, func(r *identityRows) error { return r.UpdateSession(ctx, identity.Session{Revoked: true}) }},
		"InsertStepUp":  {true, false, API, func(r *identityRows) error { return r.InsertStepUp(ctx, identity.StepUp{}) }},
		"InsertStepUp/revocation": {false, false, API, func(r *identityRows) error {
			return r.InsertStepUp(ctx, identity.StepUp{Revocation: true})
		}},
		"VerifyStepUp": {false, false, API, func(r *identityRows) error { return r.VerifyStepUp(ctx, identity.StepUp{}) }},
		"ConsumeStepUp": {false, true, API, func(r *identityRows) error {
			_, err := r.ConsumeStepUp(ctx, model.ChallengeID{}, work.ID{}, now, ports.ActionIntent{})
			return err
		}},
		"RevokeToken":          {false, true, API, func(r *identityRows) error { return r.RevokeToken(ctx, work.ID{}, now) }},
		"DeleteLoginChallenge": {false, false, API, func(r *identityRows) error { return r.DeleteLoginChallenge(ctx, model.ChallengeID{}) }},
		"AppendIdentityEvent": {false, false, API, func(r *identityRows) error {
			return r.AppendIdentityEvent(ctx, audit.IdentityEvent{InstallationID: installation})
		}},
		"AppendTokenAudit": {false, true, API, func(r *identityRows) error { return r.AppendTokenAudit(ctx, ports.AuditRecord{}) }},
	}
	methods := reflect.TypeFor[*identityRows]()
	for i := range methods.NumMethod() {
		if name := methods.Method(i).Name; !slices.Contains(reads, name) && writes[name].call == nil {
			t.Errorf("identity row method %s is neither a read nor classified under the write hold", name)
		}
	}
	for name, write := range writes {
		probe := func(rows *identityRows) error { return errors.Join(write.call(rows), errRollback) }
		if write.tenant {
			err = inRevocationTx(ctx, api, identities[API], probe)
		} else {
			err = identities[write.role].inTx(ctx, pgx.TxOptions{}, probe)
		}
		if !errors.Is(err, errRollback) || errors.Is(err, ErrUpgradeFence) != write.refused {
			t.Errorf("%s under the upgrade hold: %v (refused %v)", name, err, write.refused)
		}
	}
	called := false
	err = api.InTenantTx(ctx, scopeA, ports.ReadWrite, func(context.Context, ports.TenantTx) error { called = true; return nil })
	if !errors.Is(err, ErrUpgradeFence) || called {
		t.Fatalf("tenant write under the upgrade hold: %v", err)
	}
}

// raiseTOTPStep records a used TOTP step of the fixture user together with change.
func raiseTOTPStep(ctx context.Context, change func(*identity.User)) func(*identityRows) error {
	return func(r *identityRows) error {
		user, err := r.User(ctx, model.SubjectID(workID(subjectA)))
		if err != nil {
			return err
		}
		user.LastTOTPStep++
		change(&user)
		return r.UpdateUser(ctx, user)
	}
}

func inRevocationTx(ctx context.Context, api *Store, identities *IdentityStore, fn func(*identityRows) error) error {
	return api.InTenantTx(ctx, scopeA, ports.Revocation, func(_ context.Context, tx ports.TenantTx) error {
		rows, err := identities.InTenant(tx)
		if err != nil {
			return err
		}
		return fn(rows.(*identityRows))
	})
}

// R6DRO-001: the recovery role commits the fence and its audit event only
// after record accepts the transaction ID, and pg_xact_status reads the
// outcome back: in progress while open, aborted when record refuses or when
// the ID lies past this cluster's history, and committed otherwise.
func TestUPF11FenceTransactionStatus(t *testing.T) {
	ctx, recovery := openFixture(t, Recovery)
	_, observer := openFixture(t, Recovery)
	_, api := openFixture(t, API)
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	installation, attempt := scopeA.Ref().InstallationID, work.ID{0xfe, 1}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, err := admin.Exec(cleanup, "UPDATE codename.installations SET upgrade_failed_locked=false WHERE id=$1", postgresID(installation))
		requireOK(t, err)
		_, err = admin.Exec(cleanup, "DELETE FROM codename.installation_audit WHERE request_id=$1", postgresID(attempt))
		requireOK(t, err)
		requireOK(t, admin.Close(cleanup))
	})
	status := func(xact uint64) string {
		t.Helper()
		got, err := observer.UpgradeTransaction(ctx, xact)
		requireOK(t, err)
		return got
	}
	begin := func(record func(uint64) error) error {
		return recovery.SetUpgradeFence(ctx, installation, attempt, "upgrade", "v1.1.0", "backup", false, true, true, record)
	}
	refused := errors.New("the attempt record was not written")
	var open, committed uint64
	err = begin(func(xact uint64) error {
		open = xact
		if got := status(xact); got != "in progress" {
			t.Errorf("open fence transaction reads %q", got)
		}
		return refused
	})
	if locked, lookup := recovery.UpgradeLocked(ctx, installation); !errors.Is(err, refused) || lookup != nil || locked {
		t.Fatalf("a refused record committed the fence: %v, %v, locked %v", err, lookup, locked)
	}
	requireOK(t, begin(func(xact uint64) error { committed = xact; return nil }))
	for xact, want := range map[uint64]string{open: "aborted", committed: "committed", committed + 1<<32: "aborted"} {
		if got := status(xact); got != want {
			t.Errorf("transaction %d reads %q, want %q", xact, got, want)
		}
	}
	if _, err := api.UpgradeTransaction(ctx, committed); !errors.Is(err, ErrUpgradeFence) {
		t.Errorf("the API role read a fence transaction: %v", err)
	}
}
