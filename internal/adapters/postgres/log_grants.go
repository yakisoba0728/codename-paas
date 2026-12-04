package postgres

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

const logSourceAuthorizedSQL = `SELECT EXISTS (
	SELECT FROM agents a CROSS JOIN installations i
	JOIN applications app ON app.org_id=a.org_id AND app.id=$5
	WHERE i.id=$1 AND a.org_id=$2 AND a.id=$3 AND app.archived_at IS NULL
	AND a.revoked_at IS NULL AND a.approved_at IS NOT NULL AND i.trust_generation=$4
	AND a.trust_generation=$4 AND a.enrollment_generation=$6
	AND NOT (i.restore_locked OR i.upgrade_failed_locked OR i.issuance_locked)
	AND ($7::uuid IS NULL OR EXISTS (
		SELECT FROM services s WHERE s.org_id=app.org_id AND s.application_id=app.id AND s.id=$7))
	AND ($8::uuid IS NULL OR EXISTS (
		SELECT FROM operations op WHERE op.org_id=app.org_id AND op.project_id=app.project_id
		AND op.environment_id=app.environment_id AND op.id=$8 AND op.trust_generation=$4
		AND ((op.subject_kind='application' AND op.subject_id=app.id) OR EXISTS (
			SELECT FROM releases r WHERE r.org_id=app.org_id AND r.id=op.release_id AND r.application_id=app.id))))
)`

func (store *Store) logGrantTx(ctx context.Context, session ports.LogSession, source ports.LogSource,
	run func(pgx.Tx) error) error {
	if (store.role != Worker && store.role != Signer) || !source.Valid() || source.Organization != session.Organization ||
		source.Agent != session.Session.AgentID || session.Installation == (ports.ID{}) ||
		session.Session.SessionID == (ports.ID{}) || session.Session.TrustGeneration == 0 || session.Session.EnrollmentGeneration == 0 {
		return errcode.AGENT003
	}
	return store.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		installation := postgresID(session.Installation)
		if err := q.BindInstallation(ctx, installation); err != nil {
			return err
		}
		if err := q.BindIdentityOrganization(ctx, postgresID(session.Organization)); err != nil {
			return err
		}
		if err := q.ShareTrustLock(ctx, installation); err != nil {
			return err
		}
		if err := lockNodeRevocation(ctx, tx, session.Organization, false); err != nil {
			return err
		}
		var allowed bool
		err := tx.QueryRow(ctx, logSourceAuthorizedSQL, installation, postgresID(source.Organization), postgresID(source.Agent),
			session.Session.TrustGeneration, postgresID(source.Application), session.Session.EnrollmentGeneration,
			postgresID(source.Service), postgresID(source.Operation)).Scan(&allowed)
		if err != nil || !allowed {
			return errors.Join(errcode.AGENT003, err)
		}
		return run(tx)
	})
}

func (store *Store) LogCursor(ctx context.Context, session ports.LogSession, source ports.LogSource) (uint64, error) {
	var offset uint64
	err := store.logGrantTx(ctx, session, source, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT coalesce((SELECT next_offset FROM log_spool_offsets
			WHERE org_id=$1 AND agent_id=$2 AND spool_epoch=$3),0)`,
			postgresID(source.Organization), postgresID(source.Agent), postgresID(source.Epoch)).Scan(&offset)
	})
	return offset, err
}

func (store *Store) LogGrantKey(ctx context.Context, session ports.LogSession, name string, from, to time.Time) (ed25519.PublicKey, error) {
	if store.role != Worker || session.Installation != store.installation || name == "" {
		return nil, errcode.AGENT003
	}
	var public []byte
	err := store.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		installation := postgresID(session.Installation)
		if err := sqlgen.New(tx).BindInstallation(ctx, installation); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT public_key FROM trust_keys WHERE installation_id=$1 AND key_id=$2
			AND purpose='work-signing' AND trust_generation=$3 AND not_before<=$4 AND expires_at>=$5 AND revoked_at IS NULL`,
			installation, name, session.Session.TrustGeneration, from, to).Scan(&public)
	})
	if err != nil || len(public) != ed25519.PublicKeySize {
		return nil, errors.Join(errcode.AGENT003, err)
	}
	return ed25519.PublicKey(public), nil
}

func (store *Store) SignLogGrant(ctx context.Context, grant ports.LogGrantSigning, public [32]byte,
	sign func(string) ([]byte, error)) ([]byte, error) {
	now := time.Now()
	if store.role != Signer || grant.Stream == (ports.ID{}) || sign == nil ||
		grant.IssuedAt.After(now) || !grant.ExpiresAt.After(now) || grant.ExpiresAt.Sub(grant.IssuedAt) > time.Minute {
		return nil, errcode.AGENT003
	}
	var body []byte
	err := store.logGrantTx(ctx, grant.Session, grant.Source, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `SELECT key_id FROM trust_keys WHERE installation_id=$1 AND public_key=$2
			AND purpose='work-signing' AND trust_generation=$3 AND not_before<=$4 AND expires_at>=$5 AND revoked_at IS NULL
			ORDER BY not_before DESC,key_id LIMIT 1`, postgresID(grant.Session.Installation), public[:],
			grant.Session.Session.TrustGeneration, grant.IssuedAt, grant.ExpiresAt).Scan(&name)
		if err != nil {
			return errors.Join(errcode.AGENT003, err)
		}
		body, err = sign(name)
		return err
	})
	return body, err
}
