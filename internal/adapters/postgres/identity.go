package postgres

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/domain/identity"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type IdentityStore struct {
	store        *Store
	installation work.ID
	setup        cipher.AEAD
	replayKey    work.Digest
}

var _ identity.Store = (*IdentityStore)(nil)

func NewIdentityStore(store *Store, installation work.ID, key secretvalue.Value) (*IdentityStore, error) {
	if store == nil || (store.role != API && store.role != Recovery) || installation == (work.ID{}) {
		return nil, ErrPoolConfiguration
	}
	var setup cipher.AEAD
	var replayKey work.Digest
	err := key.Reveal(func(data []byte) error {
		if len(data) != 32 {
			return ErrPoolConfiguration
		}
		mac := hmac.New(sha256.New, data)
		mac.Write([]byte("codename/postgres/setup/v1"))
		mac.Write(installation[:])
		derived := mac.Sum(nil)
		defer clear(derived)
		block, err := aes.NewCipher(derived)
		if err != nil {
			return err
		}
		mac.Reset()
		mac.Write([]byte("codename/postgres/decision/v1"))
		mac.Write(installation[:])
		mac.Sum(replayKey[:0])
		setup, err = cipher.NewGCM(block)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &IdentityStore{store: store, installation: installation, setup: setup, replayKey: replayKey}, nil
}

type identityRows struct {
	q            *sqlgen.Queries
	owner        *IdentityStore
	bootstrapMAC []byte
	tenant       *tenantTx
	auditWritten bool
}

func (s *IdentityStore) inTx(ctx context.Context, options pgx.TxOptions, fn func(*identityRows) error) error {
	return s.store.inTx(ctx, options, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.BindIdentityInstallation(ctx, postgresID(s.installation)); err != nil {
			return databaseError("could not bind installation", err)
		}
		return fn(&identityRows{q: q, owner: s})
	})
}

func (s *IdentityStore) InIdentityTx(ctx context.Context, installation work.ID, fn func(context.Context, identity.Rows) error) error {
	if installation != s.installation || fn == nil {
		return ErrTenantScope
	}
	var auditWritten bool
	err := s.inTx(ctx, pgx.TxOptions{}, func(rows *identityRows) error {
		if err := rows.q.ShareTrustLock(ctx, postgresID(installation)); err != nil {
			return databaseError("could not lock identity trust", err)
		}
		err := fn(ctx, rows)
		auditWritten = rows.auditWritten
		return err
	})
	if observer := ports.RequestAuditObserverFromContext(ctx); err == nil && auditWritten && observer != nil {
		observer.ObserveInstallationAudit()
	}
	return err
}

func (s *IdentityStore) InTenant(transaction ports.TenantTx) (identity.TenantRows, error) {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store != s.store || tx.session.scope.Ref().InstallationID != s.installation || s.store.role != API {
		return nil, ErrTenantScope
	}
	return &identityRows{q: tx.queries, owner: s, tenant: tx}, nil
}

type InstallationAccess struct {
	Profile              string
	Isolation            string
	Origin               string
	Ready                bool
	AdminMFA             bool
	DREvidenceConfigured bool
	RestoreLocked        bool
	UpgradeFailureLocked bool
	HistoryRegressed     bool
}

func (s *IdentityStore) Access(ctx context.Context) (access InstallationAccess, err error) {
	err = s.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(rows *identityRows) error {
		state, err := rows.q.IdentityInstallation(ctx, postgresID(s.installation))
		if err != nil {
			return databaseError("could not read installation configuration", err)
		}
		access = InstallationAccess{Profile: state.AccessProfile, Isolation: state.IsolationProfile,
			Origin: state.ManagementOrigin, Ready: state.BootstrappedAt.Valid, RestoreLocked: state.RestoreLocked,
			UpgradeFailureLocked: state.UpgradeFailedLocked, HistoryRegressed: state.HistoryRegressed}
		access.DREvidenceConfigured, err = rows.q.CheckpointEvidenceConfigured(ctx, postgresID(s.installation))
		if err != nil {
			return databaseError("could not read checkpoint verification status", err)
		}
		if access.Ready {
			access.AdminMFA, err = rows.ownerAdminMFA(ctx)
		}
		return err
	})
	return access, err
}

func (r *identityRows) ownerAdminMFA(ctx context.Context) (bool, error) {
	installation := postgresID(r.owner.installation)
	org, err := r.q.OwnerOrganization(ctx, installation)
	if err != nil {
		return false, lookupError(err)
	}
	if err := r.q.BindIdentityOrganization(ctx, org); err != nil {
		return false, lookupError(err)
	}
	admins, err := r.q.OwnerAdministrators(ctx, org)
	if err != nil {
		return false, lookupError(err)
	}
	for _, admin := range admins {
		if err := r.q.BindIdentitySubject(ctx, admin); err != nil {
			return false, lookupError(err)
		}
		hasMFA, err := r.q.AdminHasMFA(ctx, sqlgen.AdminHasMFAParams{InstallationID: installation, ID: admin})
		if err != nil || hasMFA {
			return hasMFA, lookupError(err)
		}
	}
	return false, nil
}

func (s *IdentityStore) OwnerOrganization(ctx context.Context) (org work.ID, err error) {
	err = s.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(rows *identityRows) error {
		id, err := rows.q.OwnerOrganization(ctx, postgresID(s.installation))
		org = id.Bytes
		return lookupError(err)
	})
	return org, err
}

func (s *IdentityStore) AuthorizeOrganization(ctx context.Context, organization work.ID, subject model.SubjectID) error {
	return s.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(rows *identityRows) error {
		org := postgresID(organization)
		if err := rows.q.BindIdentityOrganization(ctx, org); err != nil {
			return databaseError("could not bind organization", err)
		}
		_, err := rows.q.AuthorizedOrganization(ctx, sqlgen.AuthorizedOrganizationParams{
			InstallationID: postgresID(s.installation), ID: org, UserID: postgresID(work.ID(subject)),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.AUTH002
		}
		return lookupError(err)
	})
}

func (r *identityRows) TrustGeneration(ctx context.Context) (work.Generation, error) {
	value, err := r.q.LockTrustGeneration(ctx, postgresID(r.owner.installation))
	return work.Generation(unsignedCounter(value)), lookupError(err)
}

func (r *identityRows) HasOwner(ctx context.Context) (bool, error) {
	installation := postgresID(r.owner.installation)
	if err := r.q.LockBootstrap(ctx, installation); err != nil {
		return false, databaseError("could not lock bootstrap", err)
	}
	state, err := r.q.IdentityInstallation(ctx, installation)
	if err != nil || state.BootstrappedAt.Valid {
		return state.BootstrappedAt.Valid, databaseError("could not read bootstrap state", err)
	}
	org, err := r.q.OwnerOrganization(ctx, installation)
	return org.Valid, lookupError(err)
}

func (r *identityRows) UserByName(ctx context.Context, account string) (identity.User, error) {
	if err := r.q.BindIdentityAccount(ctx, account); err != nil {
		return identity.User{}, lookupError(err)
	}
	row, err := r.q.FindIdentityUser(ctx, sqlgen.FindIdentityUserParams{
		InstallationID: postgresID(r.owner.installation), AccountName: account,
	})
	return userFromRow(sqlgen.LockIdentityUserRow(row)), lookupError(err)
}

func (r *identityRows) User(ctx context.Context, subject model.SubjectID) (identity.User, error) {
	user := postgresID(work.ID(subject))
	if err := r.q.BindIdentitySubject(ctx, user); err != nil {
		return identity.User{}, lookupError(err)
	}
	row, err := r.q.LockIdentityUser(ctx, sqlgen.LockIdentityUserParams{
		InstallationID: postgresID(r.owner.installation), ID: user,
	})
	if r.tenant != nil && subject != r.tenant.session.PrincipalID() {
		restore := r.q.BindIdentitySubject(ctx, postgresID(work.ID(r.tenant.session.PrincipalID())))
		return userFromRow(row), errors.Join(lookupError(err), lookupError(restore))
	}
	return userFromRow(row), lookupError(err)
}

func userFromRow(row sqlgen.LockIdentityUserRow) identity.User {
	return identity.User{ID: model.SubjectID(row.ID.Bytes), Account: row.AccountName,
		PasswordPHC: row.PasswordPhc, TOTPCiphertext: row.MfaCiphertext, Disabled: row.DisabledAt.Valid,
		CredentialGeneration: work.Generation(unsignedCounter(row.CredentialGeneration)), LastTOTPStep: unsignedCounter(row.LastTotpStep)}
}

func (r *identityRows) CreateOwner(ctx context.Context, user identity.User, codes []work.Digest) error {
	if err := requireUpgradeWrites(ctx, r.q, r.owner.installation); err != nil {
		return err
	}
	organization, err := (id.Random{}).New()
	if err != nil {
		return err
	}
	org, subject, installation := postgresID(organization), postgresID(work.ID(user.ID)), postgresID(r.owner.installation)
	if err := r.insertOwner(ctx, org, subject, installation, user); err != nil {
		return databaseError("could not insert initial owner", err)
	}
	for _, code := range codes {
		if err := r.q.InsertRecoveryCode(ctx, sqlgen.InsertRecoveryCodeParams{UserID: subject, CodeMac: code[:]}); err != nil {
			return databaseError("could not store recovery code", err)
		}
	}
	return requireWrite(r.q.MarkBootstrapped(ctx, installation))
}

func (r *identityRows) insertOwner(ctx context.Context, org, subject, installation pgtype.UUID, user identity.User) error {
	if err := r.q.BindIdentitySubject(ctx, subject); err != nil {
		return err
	}
	if err := r.q.BindIdentityOrganization(ctx, org); err != nil {
		return err
	}
	if err := r.q.InsertIdentityUser(ctx, sqlgen.InsertIdentityUserParams{ID: subject, InstallationID: installation,
		AccountName: user.Account, PasswordPhc: user.PasswordPHC, MfaCiphertext: user.TOTPCiphertext,
		CredentialGeneration: signedStepGeneration(uint64(user.CredentialGeneration)), LastTotpStep: signedStepGeneration(uint64(user.LastTOTPStep))}); err != nil {
		return err
	}
	if err := r.q.InsertOwnerOrganization(ctx, sqlgen.InsertOwnerOrganizationParams{ID: org, InstallationID: installation}); err != nil {
		return err
	}
	if err := r.q.InsertOwnerOrganizationLink(ctx, sqlgen.InsertOwnerOrganizationLinkParams{InstallationID: installation, OrgID: org}); err != nil {
		return err
	}
	return r.q.InsertOwnerMembership(ctx, sqlgen.InsertOwnerMembershipParams{OrgID: org, UserID: subject})
}

func (r *identityRows) UpdateUser(ctx context.Context, user identity.User) error {
	if err := requireUpgradeWrites(ctx, r.q, r.owner.installation); err != nil {
		if !errors.Is(err, ErrUpgradeFence) {
			return err
		}
		current, lookup := r.User(ctx, user.ID)
		if lookup != nil || !recordsTOTPStep(current, user) {
			return errors.Join(err, lookup)
		}
	}
	return requireWrite(r.q.UpdateIdentityUser(ctx, sqlgen.UpdateIdentityUserParams{
		ID: postgresID(work.ID(user.ID)), InstallationID: postgresID(r.owner.installation),
		AccountName: user.Account, PasswordPhc: user.PasswordPHC, MfaCiphertext: user.TOTPCiphertext,
		CredentialGeneration: signedStepGeneration(uint64(user.CredentialGeneration)), LastTotpStep: signedStepGeneration(uint64(user.LastTOTPStep)), Disabled: user.Disabled,
	}))
}

// recordsTOTPStep reports whether next only raises the last used TOTP step,
// the replay record that step-up verification keeps writing under the
// upgrade write hold (R6DRO-013).
func recordsTOTPStep(current, next identity.User) bool {
	return next.ID == current.ID && next.Account == current.Account && next.PasswordPHC == current.PasswordPHC &&
		bytes.Equal(next.TOTPCiphertext, current.TOTPCiphertext) && next.Disabled == current.Disabled &&
		next.CredentialGeneration == current.CredentialGeneration && next.LastTOTPStep > current.LastTOTPStep
}

func (r *identityRows) ReplaceBootstrapToken(ctx context.Context, token identity.BootstrapToken) error {
	if r.owner.store.role != Recovery {
		return errcode.AUTH002
	}
	if err := requireUpgradeWrites(ctx, r.q, r.owner.installation); err != nil {
		return err
	}
	installation := postgresID(r.owner.installation)
	if err := r.q.RevokeBootstrapTokens(ctx, installation); err != nil {
		return databaseError("could not revoke bootstrap credentials", err)
	}
	return databaseError("could not store bootstrap credential", r.q.InsertBootstrapToken(ctx, sqlgen.InsertBootstrapTokenParams{
		InstallationID: installation, TokenMac: token.MAC[:], ExpiresAt: timestamp(token.ExpiresAt),
	}))
}

func (r *identityRows) ConsumeBootstrapToken(ctx context.Context, mac work.Digest, now time.Time) (bool, error) {
	if err := requireUpgradeWrites(ctx, r.q, r.owner.installation); err != nil {
		return false, err
	}
	count, err := r.q.ConsumeBootstrapToken(ctx, sqlgen.ConsumeBootstrapTokenParams{
		InstallationID: postgresID(r.owner.installation), TokenMac: mac[:], At: timestamp(now),
	})
	if count == 1 {
		r.bootstrapMAC = mac[:]
	}
	return count == 1, databaseError("could not consume bootstrap credential", err)
}

func (r *identityRows) InsertLoginChallenge(ctx context.Context, challenge identity.LoginChallenge) error {
	if err := requireUpgradeWrites(ctx, r.q, r.owner.installation); err != nil {
		return err
	}
	challengeID := work.ID(challenge.ID)
	purpose := "login"
	var packet []byte
	var tokenMAC any
	var generation any = signedStepGeneration(uint64(challenge.Generation))
	if challenge.SetupUser.ID != (model.SubjectID{}) {
		if len(r.bootstrapMAC) == 0 {
			return errcode.AUTH001
		}
		purpose, tokenMAC, generation = "setup", r.bootstrapMAC, nil
		data, err := json.Marshal(challenge.SetupUser)
		if err != nil {
			return err
		}
		defer clear(data)
		nonce := make([]byte, r.owner.setup.NonceSize())
		rand.Read(nonce)
		packet = r.owner.setup.Seal(nonce, nonce, data, challengeID[:])
	} else if err := r.checkRecoveryLogin(ctx, challenge.UserID, challenge.TrustGeneration); err != nil {
		return err
	}
	if err := r.q.BindIdentityChallenge(ctx, postgresID(challengeID)); err != nil {
		return lookupError(err)
	}
	return databaseError("could not insert MFA challenge", r.q.InsertIdentityChallenge(ctx, sqlgen.InsertIdentityChallengeParams{
		ID: postgresID(challengeID), InstallationID: postgresID(r.owner.installation), UserID: postgresID(work.ID(challenge.UserID)),
		Purpose: purpose, ChallengeMac: challenge.MAC[:], PendingCiphertext: packet, ExpiresAt: timestamp(challenge.ExpiresAt),
		CredentialGeneration: generation, TrustGeneration: signedStepGeneration(uint64(challenge.TrustGeneration)), BootstrapTokenMac: tokenMAC,
	}))
}

func (r *identityRows) SetupChallenge(ctx context.Context, id model.ChallengeID) (identity.LoginChallenge, error) {
	challengeID := postgresID(work.ID(id))
	if err := r.q.BindIdentityChallenge(ctx, challengeID); err != nil {
		return identity.LoginChallenge{}, lookupError(err)
	}
	row, err := r.q.LockSetupChallenge(ctx, sqlgen.LockSetupChallengeParams{InstallationID: postgresID(r.owner.installation), ID: challengeID})
	if err != nil {
		return identity.LoginChallenge{}, lookupError(err)
	}
	nonceSize := r.owner.setup.NonceSize()
	if len(row.PendingCiphertext) < nonceSize {
		return identity.LoginChallenge{}, errcode.PLATFORM001
	}
	nonce, packet := row.PendingCiphertext[:nonceSize], row.PendingCiphertext[nonceSize:]
	data, err := r.owner.setup.Open(nil, nonce, packet, id[:])
	if err != nil {
		return identity.LoginChallenge{}, databaseError("could not open bootstrap challenge", err)
	}
	defer clear(data)
	challenge := challengeFromRow(sqlgen.LockLoginChallengeRow(row))
	err = json.Unmarshal(data, &challenge.SetupUser)
	return challenge, databaseError("could not decode bootstrap challenge", err)
}

func (r *identityRows) LoginChallenge(ctx context.Context, mac work.Digest) (identity.LoginChallenge, error) {
	if err := r.q.BindCredentialMAC(ctx, mac[:]); err != nil {
		return identity.LoginChallenge{}, lookupError(err)
	}
	installation := postgresID(r.owner.installation)
	row, err := r.q.FindLoginChallenge(ctx, sqlgen.FindLoginChallengeParams{InstallationID: installation, ChallengeMac: mac[:]})
	if err != nil {
		return identity.LoginChallenge{}, lookupError(err)
	}
	if err := r.q.BindIdentityChallenge(ctx, row.ID); err != nil {
		return identity.LoginChallenge{}, lookupError(err)
	}
	locked, err := r.q.LockLoginChallenge(ctx, sqlgen.LockLoginChallengeParams{InstallationID: installation, ID: row.ID})
	return challengeFromRow(locked), lookupError(err)
}

func challengeFromRow(row sqlgen.LockLoginChallengeRow) identity.LoginChallenge {
	return identity.LoginChallenge{ID: model.ChallengeID(row.ID.Bytes), UserID: model.SubjectID(row.UserID.Bytes),
		MAC: digestValue(row.ChallengeMac), ExpiresAt: row.ExpiresAt.Time,
		Generation: work.Generation(unsignedCounter(row.CredentialGeneration)), TrustGeneration: work.Generation(unsignedCounter(row.TrustGeneration))}
}

func (r *identityRows) DeleteLoginChallenge(ctx context.Context, id model.ChallengeID) error {
	return requireWrite(r.q.ConsumeIdentityChallenge(ctx, sqlgen.ConsumeIdentityChallengeParams{
		InstallationID: postgresID(r.owner.installation), ID: postgresID(work.ID(id)),
	}))
}

func (r *identityRows) ConsumeRecoveryCode(ctx context.Context, subject model.SubjectID, mac work.Digest, now time.Time) (bool, error) {
	if err := requireUpgradeWrites(ctx, r.q, r.owner.installation); err != nil {
		return false, err
	}
	count, err := r.q.ConsumeRecoveryCode(ctx, sqlgen.ConsumeRecoveryCodeParams{
		UserID: postgresID(work.ID(subject)), CodeMac: mac[:], ConsumedAt: timestamp(now),
	})
	return count == 1, databaseError("could not consume recovery code", err)
}

func timestamp(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value, Valid: !value.IsZero()}
}

func digestValue(data []byte) (digest work.Digest) {
	copy(digest[:], data)
	return digest
}

func lookupError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	return databaseError("could not read scoped postgres row", err)
}

func requiredLookupError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.RES001
	}
	return lookupError(err)
}

func requireWrite(count int64, err error) error {
	if err != nil {
		return databaseError("could not update scoped postgres row", err)
	}
	if count != 1 {
		return ErrNotFound
	}
	return nil
}

func (r *identityRows) AppendIdentityEvent(ctx context.Context, event audit.IdentityEvent) error {
	if event.InstallationID != r.owner.installation {
		return ErrTenantScope
	}
	err := writeInstallationAudit(ctx, r.q, event)
	if err == nil && event.RequestID == ports.RequestIDFromContext(ctx) {
		r.auditWritten = true
	}
	return err
}

func unsignedCounter(value int64) uint64 {
	if value < 0 {
		return 0
	}
	return uint64(value)
}
