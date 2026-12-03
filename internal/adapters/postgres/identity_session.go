package postgres

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/domain/identity"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5/pgtype"
)

func (r *identityRows) SessionByMAC(ctx context.Context, mac work.Digest) (identity.Session, error) {
	if err := r.q.BindCredentialMAC(ctx, mac[:]); err != nil {
		return identity.Session{}, lookupError(err)
	}
	row, err := r.q.FindHumanSession(ctx, mac[:])
	if err != nil {
		return identity.Session{}, lookupError(err)
	}
	return r.lockSession(ctx, row.ID, row.UserID)
}

type humanSessionKey struct{}

// WithSession binds an authenticated session to subject-scoped identity reads.
func (s *IdentityStore) WithSession(ctx context.Context, session ports.HumanSession) context.Context {
	return context.WithValue(ctx, humanSessionKey{}, session)
}

func boundHumanSession(ctx context.Context) ports.HumanSession {
	session, _ := ctx.Value(humanSessionKey{}).(ports.HumanSession)
	return session
}

func (r *identityRows) Session(ctx context.Context, id work.ID) (identity.Session, error) {
	session := boundHumanSession(ctx)
	subject := session.Subject
	if r.tenant != nil {
		subject = r.tenant.session.PrincipalID()
	} else if session.ID != id {
		return identity.Session{}, nil
	}
	if id == (work.ID{}) || subject == (model.SubjectID{}) {
		return identity.Session{}, nil
	}
	return r.lockSession(ctx, postgresID(id), postgresID(work.ID(subject)))
}

func (r *identityRows) lockSession(ctx context.Context, session, user pgtype.UUID) (identity.Session, error) {
	if err := r.q.BindIdentitySubject(ctx, user); err != nil {
		return identity.Session{}, lookupError(err)
	}
	if err := r.q.BindIdentitySession(ctx, session); err != nil {
		return identity.Session{}, lookupError(err)
	}
	row, err := r.q.LockHumanSession(ctx, session)
	if err != nil || row.UserID != user {
		return identity.Session{}, lookupError(err)
	}
	return identity.Session{
		HumanSession: ports.HumanSession{ID: row.ID.Bytes, Subject: model.SubjectID(row.UserID.Bytes), ExpiresAt: row.ExpiresAt.Time},
		MAC:          digestValue(row.SessionMac), CredentialGeneration: work.Generation(unsignedCounter(row.CredentialGeneration)),
		TrustGeneration: work.Generation(unsignedCounter(row.TrustGeneration)), AuthenticatedAt: row.AuthenticatedAt.Time,
		RecentMFAAt: row.RecentMfaAt.Time, LastSeenAt: row.LastSeenAt.Time, Revoked: row.RevokedAt.Valid,
	}, nil
}

func (r *identityRows) InsertSession(ctx context.Context, session identity.Session) error {
	if err := requireUpgradeWrites(ctx, r.q, r.owner.installation); err != nil {
		return err
	}
	if err := r.checkRecoveryLogin(ctx, session.Subject, session.TrustGeneration); err != nil {
		return err
	}
	return databaseError("could not insert session", r.q.InsertHumanSession(ctx, sqlgen.InsertHumanSessionParams{
		ID: postgresID(session.ID), UserID: postgresID(work.ID(session.Subject)), SessionMac: session.MAC[:],
		CredentialGeneration: signedStepGeneration(uint64(session.CredentialGeneration)), TrustGeneration: signedStepGeneration(uint64(session.TrustGeneration)),
		AuthenticatedAt: timestamp(session.AuthenticatedAt), RecentMfaAt: timestamp(session.RecentMFAAt),
		LastSeenAt: timestamp(session.LastSeenAt), ExpiresAt: timestamp(session.ExpiresAt),
	}))
}

func (r *identityRows) UpdateSession(ctx context.Context, session identity.Session) error {
	return requireWrite(r.q.UpdateHumanSession(ctx, sqlgen.UpdateHumanSessionParams{
		ID: postgresID(session.ID), LastSeenAt: timestamp(session.LastSeenAt), Revoked: session.Revoked,
	}))
}

func (r *identityRows) InsertStepUp(ctx context.Context, challenge identity.StepUp) error {
	if !challenge.Revocation {
		if err := requireUpgradeWrites(ctx, r.q, r.owner.installation); err != nil {
			return err
		}
	}
	return databaseError("could not insert step-up challenge", r.q.InsertStepUpChallenge(ctx, sqlgen.InsertStepUpChallengeParams{
		ID: postgresID(work.ID(challenge.ID)), SessionID: postgresID(challenge.SessionID),
		RequestDigest: challenge.Binding[:], ChallengeExpiresAt: timestamp(challenge.ExpiresAt),
	}))
}

func (r *identityRows) StepUp(ctx context.Context, id model.ChallengeID) (identity.StepUp, error) {
	row, err := r.q.FindStepUpChallenge(ctx, postgresID(work.ID(id)))
	return stepUpFromRow(row), lookupError(err)
}

func (r *identityRows) StepUpByMAC(ctx context.Context, mac work.Digest) (identity.StepUp, error) {
	row, err := r.q.FindStepUpProof(ctx, mac[:])
	return stepUpFromRow(sqlgen.FindStepUpChallengeRow(row)), lookupError(err)
}

func stepUpFromRow(row sqlgen.FindStepUpChallengeRow) identity.StepUp {
	return identity.StepUp{ID: model.ChallengeID(row.ID.Bytes), SessionID: row.SessionID.Bytes,
		Binding: digestValue(row.RequestDigest), ExpiresAt: row.ChallengeExpiresAt.Time,
		ProofMAC: digestValue(row.ProofMac), ProofExpiresAt: row.ProofExpiresAt.Time}
}

func (r *identityRows) VerifyStepUp(ctx context.Context, step identity.StepUp) error {
	return requireWrite(r.q.UpdateStepUpProof(ctx, sqlgen.UpdateStepUpProofParams{
		ID: postgresID(work.ID(step.ID)), ProofMac: step.ProofMAC[:], ProofExpiresAt: timestamp(step.ProofExpiresAt),
	}))
}

func (r *identityRows) ConsumeStepUp(ctx context.Context, id model.ChallengeID, session work.ID, now time.Time, intent ports.ActionIntent) (bool, error) {
	result, err := r.q.ConsumeStepUpProof(ctx, sqlgen.ConsumeStepUpProofParams{
		ChallengeID: postgresID(work.ID(id)), SessionID: postgresID(session), ConsumedAt: timestamp(now),
		Action: pgtype.Text{String: string(intent.Action), Valid: true}, ActionIntentDigest: intent.Digest[:],
	})
	return result == 1, databaseError("could not consume step-up proof", err)
}

func (r *identityRows) checkRecoveryLogin(ctx context.Context, user model.SubjectID, generation work.Generation) error {
	installation, subject := postgresID(r.owner.installation), postgresID(work.ID(user))
	window, err := r.q.RecoveryLoginWindow(ctx, sqlgen.RecoveryLoginWindowParams{
		InstallationID: installation, Generation: signedStepGeneration(uint64(generation)),
	})
	if err != nil {
		return databaseError("could not check recovery login stage", err)
	}
	if !window.RecoveryLocked {
		return nil
	}
	if !window.AdministratorWindow {
		return errcode.AUTH001
	}
	org, err := r.q.OwnerOrganization(ctx, installation)
	if err != nil {
		return errcode.AUTH001
	}
	if err := r.q.BindIdentityOrganization(ctx, org); err != nil {
		return databaseError("could not bind recovery login organization", err)
	}
	if err := r.q.BindIdentitySubject(ctx, subject); err != nil {
		return databaseError("could not bind recovery administrator", err)
	}
	isAdmin, err := r.q.RecoveryLoginAdministrator(ctx, sqlgen.RecoveryLoginAdministratorParams{
		InstallationID: installation, OrgID: org, UserID: subject,
	})
	if err != nil {
		return databaseError("could not check recovery administrator", err)
	}
	if !isAdmin {
		return errcode.AUTH001
	}
	return nil
}
