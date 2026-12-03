//go:build integration && linux

package backup_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/url"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

func TestRecoveryEmergencyDatabase(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	ctx = ports.WithRequestID(ctx, ports.RequestID(work.ID{63}))
	admin, err := pgx.Connect(ctx, dsn)
	must(t, err)
	defer func() { _ = admin.Close(ctx) }()
	f := openEmergencyFixture(t, ctx, admin, dsn)
	stale := seedEmergencyEvidence(t, ctx, admin, f)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(private)
	seedEmergencyRecoveryKey(t, ctx, admin, public)

	logins := fixtureReplacementLogins(map[string]string{
		"api": "fixture_codename_api", "recovery": "fixture_codename_recovery",
	})

	sign := func(message []byte) ([]byte, error) { return ed25519.Sign(private, message), nil }
	input := postgres.RecoveryEmergency{Session: stale.Session, Key: public, Sign: sign, Reason: "checkpoint storage lost"}
	assertRejected := func() {
		t.Helper()
		_, err := postgres.BreakGlassAndRotate(ctx, dsn, installation, input, logins)
		requireError(t, err, recovery.ErrRestore)
	}
	assertRejected() // Emergency recovery is blocked until checkpoint verification has failed.
	requireError(t, f.service.Replay(ctx, installation, recovery.Head{}, nil, public), recovery.ErrCheckpoint)
	assertRejected() // MFA predates the failed checkpoint verification.

	fresh := f.owner.loginAt(t, ctx, time.Now())
	defer fresh.Token.Destroy()
	input.Session = fresh.Session
	input.Sign = func([]byte) ([]byte, error) { return make([]byte, ed25519.SignatureSize), nil }
	assertRejected()
	input.Sign = sign
	status, err := f.service.Status(ctx, installation)
	must(t, err)
	if status.Stage != recovery.CheckpointUnavailable || status.Emergency {
		t.Fatalf("rejected emergency recovery changed stage: %+v", status)
	}

	report, err := postgres.BreakGlassAndRotate(ctx, dsn, installation, input, logins)
	must(t, err)
	verifyEmergencyDatabaseLogins(t, dsn, f, logins)
	service := openReplacementRecovery(t, ctx, dsn, logins)
	status, err = service.Status(ctx, installation)
	must(t, err)
	assertEmergencyReport(t, ctx, admin, status, report, f.other, fresh.Session)
}

func fixtureReplacementLogins(previous map[string]string) []postgres.LoginReplacement {
	roles := []string{"api", "worker", "signer", "gateway", "recovery", "backup", "migrator"}
	logins := make([]postgres.LoginReplacement, 0, len(roles))
	for _, role := range roles {
		logins = append(logins, postgres.LoginReplacement{
			Base: "codename_" + role, Previous: previous[role], Login: "replacement_" + role, Password: rand.Text(),
		})
	}
	return logins
}

func openReplacementRecovery(t *testing.T, ctx context.Context, dsn string, logins []postgres.LoginReplacement) *postgres.RecoveryStore {
	t.Helper()
	address, err := url.Parse(dsn)
	must(t, err)
	for _, login := range logins {
		if login.Base == string(postgres.Recovery) {
			address.User = url.UserPassword(login.Login, login.Password)
			store := openTargetStore(t, ctx, address.String(), postgres.Recovery)
			service, err := postgres.NewLocalRecoveryStore(store)
			must(t, err)
			return service
		}
	}
	t.Fatal("fixture is missing the replacement recovery login")
	return nil
}

func verifyEmergencyDatabaseLogins(t *testing.T, dsn string, f emergencyFixture, logins []postgres.LoginReplacement) {
	t.Helper()
	for _, previous := range []string{f.apiDSN, f.recoveryDSN} {
		address, err := url.Parse(previous)
		must(t, err)
		password, _ := address.User.Password()
		assertLogin(t, t.Context(), dsn, address.User.Username(), password, false)
	}
	for _, login := range logins {
		assertLogin(t, t.Context(), dsn, login.Login, login.Password, true)
	}
}
