package postgres

import (
	"context"
	"errors"
	"fmt"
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
		"CreateOwner": {true, false, API, func(r *identityRows) error { return r.CreateOwner(ctx, identity.User{}, nil) }},
		"UpdateUser": {true, false, API, func(r *identityRows) error {
			user, err := r.User(ctx, model.SubjectID(workID(subjectA)))
			if err != nil {
				return err
			}
			user.LastTOTPStep++
			if err := r.UpdateUser(ctx, user); err != nil {
				return fmt.Errorf("recording a used TOTP step: %v", err)
			}
			user.LastTOTPStep++
			var refusal error
			for field, change := range map[string]func(*identity.User){
				"credential generation": func(u *identity.User) { u.CredentialGeneration++ },
				"disabled":              func(u *identity.User) { u.Disabled = true },
				"password":              func(u *identity.User) { u.PasswordPHC += "-changed" },
			} {
				changed := user
				change(&changed)
				if refusal = r.UpdateUser(ctx, changed); !errors.Is(refusal, ErrUpgradeFence) {
					return fmt.Errorf("TOTP step with a %s change: %v", field, refusal)
				}
			}
			return refusal
		}},
		"ReplaceBootstrapToken": {true, false, Recovery, func(r *identityRows) error { return r.ReplaceBootstrapToken(ctx, identity.BootstrapToken{}) }},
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
			_, err := r.ConsumeStepUp(ctx, model.ChallengeID{}, work.ID{}, now)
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

func inRevocationTx(ctx context.Context, api *Store, identities *IdentityStore, fn func(*identityRows) error) error {
	return api.InTenantTx(ctx, scopeA, ports.Revocation, func(_ context.Context, tx ports.TenantTx) error {
		rows, err := identities.InTenant(tx)
		if err != nil {
			return err
		}
		return fn(rows.(*identityRows))
	})
}
