package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type RouteOwnership struct {
	store *Store
	scope ports.TenantScope
}

func (store *Store) RouteOwnership(scope ports.TenantScope) RouteOwnership {
	return RouteOwnership{store: store, scope: scope}
}

func (s RouteOwnership) GetOrIssue(ctx context.Context, key ports.HostClaim, candidate ports.PendingTXT, now time.Time) (ports.PendingTXT, error) {
	if s.store.role != API || !sameClaimScope(key, s.scope) || key.Route != (ports.ID{}) ||
		candidate.Value == "" || now.IsZero() {
		return ports.PendingTXT{}, ErrTenantScope
	}
	var challenge ports.PendingTXT
	err := s.store.InTenantTx(ctx, s.scope, ports.ReadWrite, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx)
		row := tx.raw.QueryRow(ctx, `SELECT token, expires_at FROM route_dns_challenges
			WHERE org_id = $1 AND host = $2 AND expires_at > now()`, tx.org(), key.Host)
		err := row.Scan(&challenge.Value, &challenge.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			row = tx.raw.QueryRow(ctx, `INSERT INTO route_dns_challenges (org_id, host, token, expires_at)
				VALUES ($1, $2, $3, now() + interval '168 hours')
				ON CONFLICT (org_id, host) DO UPDATE SET
					token = excluded.token, issued_at = now(), expires_at = excluded.expires_at
				WHERE route_dns_challenges.expires_at <= now()
				RETURNING token, expires_at`, tx.org(), key.Host, candidate.Value)
			err = row.Scan(&challenge.Value, &challenge.ExpiresAt)
		}
		return databaseError("could not issue route challenge", err)
	})
	if err != nil {
		return ports.PendingTXT{}, err
	}
	return challenge, nil
}

// RouteHostBinding uses the apply transaction so the deferred foreign keys
// commit the reservation and desired route together with token consumption.
func RouteHostBinding(transaction ports.TenantTx) (ports.HostBindingStore, error) {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store.role != API {
		return nil, ErrTenantScope
	}
	return routeHostBinding{tx}, nil
}

type routeHostBinding struct{ tx *tenantTx }

func (b routeHostBinding) Lookup(ctx context.Context, host runtime.ApprovedHostname) (ports.HostClaim, error) {
	var route pgtype.UUID
	tx := b.tx
	err := tx.raw.QueryRow(ctx, `SELECT route_id FROM host_reservations
		WHERE host = $1 AND org_id = $2`, host, tx.org()).Scan(&route)
	if errors.Is(err, pgx.ErrNoRows) {
		return ports.HostClaim{}, nil
	}
	if err != nil {
		return ports.HostClaim{}, databaseError("could not read route reservation", err)
	}
	return ports.HostClaim{Host: host, Route: route.Bytes, Organization: tx.org().Bytes,
		Installation: tx.session.Scope().Ref().InstallationID}, nil
}

func (b routeHostBinding) Reserve(ctx context.Context, claim ports.HostClaim, token ports.PendingTXT) error {
	tx := b.tx
	if !sameClaimScope(claim, tx.session.Scope()) || claim.Route == (ports.ID{}) {
		return ErrTenantScope
	}
	result, err := tx.raw.Exec(ctx, `INSERT INTO host_reservations
		(host, installation_id, org_id, route_id, reservation_kind, reservation_generation)
		VALUES ($1, $2, $3, $4, 'route', 1) ON CONFLICT (host) DO NOTHING`,
		claim.Host, postgresID(claim.Installation), tx.org(), postgresID(claim.Route))
	if err != nil {
		return databaseError("could not bind route reservation", err)
	}
	if result.RowsAffected() != 1 {
		return errcode.ROUTE001
	}
	if token == (ports.PendingTXT{}) {
		return nil
	}
	result, err = tx.raw.Exec(ctx, `DELETE FROM route_dns_challenges
		WHERE org_id = $1 AND host = $2 AND token = $3 AND expires_at = $4 AND expires_at > now()`,
		tx.org(), claim.Host, token.Value, token.ExpiresAt)
	if err != nil {
		return databaseError("could not consume route challenge", err)
	}
	if result.RowsAffected() != 1 {
		return errcode.ROUTE002
	}
	return nil
}

func sameClaimScope(claim ports.HostClaim, scope ports.TenantScope) bool {
	return scope.Valid() && claim.Installation == scope.Ref().InstallationID &&
		claim.Organization == scope.Ref().OrganizationID && claim.Host != ""
}

func (s RouteOwnership) VerificationEvidence(ctx context.Context, claim ports.HostClaim) (bool, ports.PendingTXT, error) {
	var bound bool
	var pending ports.PendingTXT
	if !sameClaimScope(claim, s.scope) || claim.Route == (ports.ID{}) {
		return false, pending, ErrTenantScope
	}
	err := s.store.InTenantTx(ctx, s.scope, ports.ReadOnly, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx)
		ref := s.scope.Ref()
		err := tx.raw.QueryRow(ctx, `
SELECT EXISTS (
    SELECT FROM host_reservations WHERE (host,org_id,route_id)=($5,$1,$4)
)
FROM routes
WHERE (org_id,project_id,environment_id,id,host)=($1,$2,$3,$4,$5)`,
			tx.org(), postgresID(ref.ProjectID), postgresID(ref.EnvironmentID), postgresID(claim.Route), claim.Host).Scan(&bound)
		if err != nil {
			return errorsOrNotFoundCode(err, "could not read route proof scope")
		}
		if bound {
			return nil
		}
		err = tx.raw.QueryRow(ctx, `
SELECT token,expires_at FROM route_dns_challenges WHERE org_id=$1 AND host=$2 AND expires_at>statement_timestamp()`,
			tx.org(), claim.Host).Scan(&pending.Value, &pending.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return databaseError("could not read current route proof", err)
	})
	return bound, pending, err
}
