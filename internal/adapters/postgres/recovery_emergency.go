package postgres

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type RecoveryEmergency struct {
	Session ports.HumanSession
	Reason  string
	Key     ed25519.PublicKey
	Sign    func([]byte) ([]byte, error)
}

// EmergencyReport lists the affected objects without exposing credential values.
type EmergencyReport struct {
	DisabledUsers []work.ID               `json:"disabledUsers"`
	Sessions      []work.ID               `json:"revokedSessions"`
	Organizations []EmergencyOrganization `json:"organizations"`
}

type EmergencyOrganization struct {
	Organization work.ID   `json:"organization"`
	APITokens    []work.ID `json:"revokedAPITokens"`
	Confirmation []work.ID `json:"revokedConfirmationTokens"`
	Enrollments  []work.ID `json:"revokedEnrollments"`
	Nodes        []work.ID `json:"nodesNeedingNewCertificates"`
	Providers    []work.ID `json:"providersNeedingNewCredentials"`
}

// BreakGlassAndRotate invalidates restored authorization and replaces the database logins before publication.
func BreakGlassAndRotate(ctx context.Context, dsn string, installation work.ID, input RecoveryEmergency,
	logins []LoginReplacement,
) (EmergencyReport, error) {
	input.Reason = strings.TrimSpace(input.Reason)
	if !validExclusionReason(input.Reason) || len(input.Key) != ed25519.PublicKeySize || input.Sign == nil {
		return EmergencyReport{}, recovery.ErrRestore
	}
	var authorized recovery.State
	var report EmergencyReport
	err := rotateDatabaseLogins(ctx, dsn, installation, logins, func(ctx context.Context, tx pgx.Tx) error {
		state, err := loadRecoveryState(ctx, tx, installation)
		if err != nil {
			return err
		}
		if state.Stage != recovery.CheckpointUnavailable || state.Emergency {
			return recovery.ErrRestore
		}
		authorized = state
		return authorizeEmergency(ctx, tx, state, input)
	}, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		report, err = applyEmergencyRevocation(ctx, tx, authorized, input)
		return err
	})
	if err != nil {
		return EmergencyReport{}, err
	}
	return report, nil
}

func applyEmergencyRevocation(ctx context.Context, tx pgx.Tx, state recovery.State, input RecoveryEmergency) (EmergencyReport, error) {
	report, err := revokeEmergencyCredentials(ctx, tx, state, work.ID(input.Session.Subject))
	if err != nil {
		return EmergencyReport{}, err
	}
	next := state
	next.Stage, next.Emergency = recovery.AwaitingFence, true
	locked := recoveryTx{tx: tx, current: state}
	if err := locked.SaveRecoveryState(ctx, next); err != nil {
		return EmergencyReport{}, err
	}
	return report, writeCheckpointAudit(ctx, tx, state.Installation, "restore.break-glass", map[string]any{
		"operator": input.Session.Subject, "reason": input.Reason, "affected": report,
	})
}

func authorizeEmergency(ctx context.Context, tx pgx.Tx, state recovery.State, input RecoveryEmergency) error {
	now := time.Now().UTC()
	if _, err := trustedRecoveryKey(ctx, tx, state.Installation, input.Key, now); err != nil {
		return err
	}
	session := input.Session
	message := append([]byte("codename/recovery-emergency/1\x00"), state.Installation[:]...)
	message = binary.BigEndian.AppendUint64(message, uint64(state.Generation))
	message = append(message, session.ID[:]...)
	message = append(message, session.Subject[:]...)
	message = append(message, input.Reason...)
	signature, err := input.Sign(message)
	if err != nil || !ed25519.Verify(input.Key, message, signature) {
		return recovery.ErrRestore
	}
	fresh, err := hasEmergencyMFA(ctx, tx, state, session)
	if err != nil || !fresh {
		return errors.Join(recovery.ErrRestore, err)
	}
	return nil
}

func hasEmergencyMFA(ctx context.Context, tx pgx.Tx, state recovery.State, session ports.HumanSession) (bool, error) {
	q := sqlgen.New(tx)
	install, user := postgresID(state.Installation), postgresID(work.ID(session.Subject))
	owner, err := q.OwnerOrganization(ctx, install)
	if err != nil {
		return false, err
	}
	if err := q.BindIdentityOrganization(ctx, owner); err != nil {
		return false, err
	}
	if err := q.BindIdentitySubject(ctx, user); err != nil {
		return false, err
	}
	var fresh bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM human_sessions h JOIN users u ON u.id=h.user_id
		JOIN memberships m ON m.user_id=h.user_id AND m.org_id=$1
		JOIN recovery_states r ON r.installation_id=u.installation_id
		WHERE u.installation_id=$2 AND h.user_id=$3 AND h.id=$4 AND h.trust_generation=r.trust_generation
		AND m.revoked_at IS NULL AND u.disabled_at IS NULL AND h.revoked_at IS NULL AND h.expires_at>clock_timestamp()
		AND h.recent_mfa_at>=r.updated_at AND h.recent_mfa_at>clock_timestamp()-interval '5 minutes')`,
		owner, install, user, postgresID(session.ID)).Scan(&fresh)
	return fresh, databaseError("could not verify emergency administrator MFA", err)
}

func revokeEmergencyCredentials(ctx context.Context, tx pgx.Tx, state recovery.State, operator work.ID) (EmergencyReport, error) {
	var report EmergencyReport
	install := postgresID(state.Installation)
	users, err := emergencyIDs(ctx, tx, `SELECT id FROM users WHERE installation_id=$1 ORDER BY id`, install)
	if err != nil {
		return report, err
	}
	for _, user := range users {
		if err := sqlgen.New(tx).BindIdentitySubject(ctx, postgresID(user)); err != nil {
			return report, err
		}
		sessions, err := emergencyIDs(ctx, tx, `UPDATE human_sessions SET revoked_at=clock_timestamp()
			WHERE user_id=$1 AND revoked_at IS NULL RETURNING id`, postgresID(user))
		if err != nil {
			return report, err
		}
		report.Sessions = append(report.Sessions, sessions...)
	}
	report.DisabledUsers, err = emergencyIDs(ctx, tx, `UPDATE users SET disabled_at=clock_timestamp()
		WHERE installation_id=$1 AND id<>$2 AND disabled_at IS NULL RETURNING id`, install, postgresID(operator))
	if err != nil {
		return report, err
	}
	orgs, err := recoveryOrganizations(ctx, tx, state.Installation)
	if err != nil {
		return report, err
	}
	for _, org := range orgs {
		revoked, err := revokeEmergencyOrganization(ctx, tx, org)
		if err != nil {
			return report, err
		}
		report.Organizations = append(report.Organizations, revoked)
	}
	return report, nil
}

func revokeEmergencyOrganization(ctx context.Context, tx pgx.Tx, org work.ID) (EmergencyOrganization, error) {
	report := EmergencyOrganization{Organization: org}
	bound := postgresID(org)
	if err := sqlgen.New(tx).BindIdentityOrganization(ctx, bound); err != nil {
		return report, err
	}
	for _, item := range []struct {
		purpose string
		query   string
		ids     *[]work.ID
	}{
		{"api, ci and ai tokens", `UPDATE api_tokens SET revoked_at=clock_timestamp()
			WHERE org_id=$1 AND revoked_at IS NULL RETURNING id`, &report.APITokens},
		{"confirmation tokens", `UPDATE confirmation_tokens SET revoked_at=clock_timestamp()
			WHERE org_id=$1 AND revoked_at IS NULL RETURNING id`, &report.Confirmation},
		{"enrollments", `UPDATE enrollments SET revoked_at=clock_timestamp()
			WHERE org_id=$1 AND revoked_at IS NULL RETURNING id`, &report.Enrollments},
		{"agent certificates", `UPDATE agent_certificates SET revoked_at=clock_timestamp()
			WHERE org_id=$1 AND revoked_at IS NULL RETURNING agent_id`, &report.Nodes},
		{"provider credentials", `WITH revoked AS (UPDATE secret_versions s SET revoked_at=clock_timestamp()
			WHERE s.org_id=$1 AND s.revoked_at IS NULL AND EXISTS (SELECT FROM provider_accounts a
				WHERE a.org_id=s.org_id AND a.credential_version_id=s.id) RETURNING s.id)
			SELECT a.id FROM provider_accounts a JOIN revoked ON a.credential_version_id=revoked.id WHERE a.org_id=$1`, &report.Providers},
	} {
		ids, err := emergencyIDs(ctx, tx, item.query, bound)
		if err != nil {
			return report, databaseError("could not invalidate restored "+item.purpose, err)
		}
		*item.ids = ids
	}
	return report, nil
}

func emergencyIDs(ctx context.Context, tx pgx.Tx, query string, args ...any) ([]work.ID, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[work.ID])
}
