package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const routeNetworkEvent = "example.codename.route.network-transition"

func (store *Store) RouteNetworkWork(ctx context.Context, key ports.StepKey) (*ports.RouteNetworkWork, error) {
	var result *ports.RouteNetworkWork
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		org, op := postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID))
		var candidate bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM routes r JOIN operations o
			ON (o.org_id,o.id,o.subject_id)=(r.org_id,r.pending_operation_id,r.id)
			WHERE r.org_id=$1 AND o.id=$2 AND o.finished_at IS NULL AND o.phase NOT IN ('Held','Cancelling')
			  AND o.cancel_requested_at IS NULL AND (r.pending_change='exposure-change'
			  OR (r.pending_change='dns-change' AND r.dns_mode='managed')
			  OR (r.pending_change='delete' AND (r.dns_mode='managed' OR r.exposure_mode='tunnel'))))`, org, op).Scan(&candidate)
		if err != nil || !candidate {
			return databaseError("could not classify route network operation", err)
		}
		value, err := store.loadRouteNetworkWork(ctx, tx, key)
		result = &value
		return err
	})
	return result, err
}

const routeNetworkSource = `
SELECT o.project_id,o.environment_id,r.selected_group_id,r.id,r.host,r.route_generation::bigint,r.exposure_mode,
       coalesce(r.pending_exposure_mode,''),r.pending_change,r.dns_mode='managed',r.account_id,r.tunnel_id,r.pending_tunnel_id,
       coalesce(a.provider_account_id,''),coalesce(t.remote_id::text,''),coalesce(nt.remote_id::text,''),
       v.secret_id,v.id,coalesce(v.purpose,''),
       o.plan_digest,p.typed_input
FROM routes r
JOIN operations o ON (o.org_id,o.id,o.subject_id,o.project_id,o.environment_id)
	=(r.org_id,r.pending_operation_id,r.id,r.project_id,r.environment_id)
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
JOIN organizations g ON g.id=o.org_id
JOIN installations i ON i.id=g.installation_id
JOIN environments env ON (env.org_id,env.project_id,env.id)=(r.org_id,r.project_id,r.environment_id)
JOIN placement_groups pg ON (pg.org_id,pg.id)=(r.org_id,r.selected_group_id)
JOIN operation_authorizations auth ON (auth.org_id,auth.operation_id)=(o.org_id,o.id)
JOIN memberships m ON (m.org_id,m.user_id)=(auth.org_id,auth.principal_user_id)
JOIN users u ON u.id=m.user_id
LEFT JOIN human_sessions s ON (s.id,s.user_id)=(auth.principal_session_id,u.id)
LEFT JOIN api_tokens k ON (k.org_id,k.id,k.issued_by)=(auth.org_id,auth.principal_token_id,u.id)
LEFT JOIN provider_accounts a ON (a.org_id,a.id)=(r.org_id,coalesce(r.pending_account_id,r.account_id))
LEFT JOIN secret_versions v ON (v.org_id,v.id)=(a.org_id,a.credential_version_id) AND v.revoked_at IS NULL
LEFT JOIN tunnels t ON (t.org_id,t.id)=(r.org_id,r.tunnel_id)
LEFT JOIN tunnels nt ON (nt.org_id,nt.id)=(r.org_id,r.pending_tunnel_id)
WHERE r.org_id=$1 AND o.id=$2 AND o.trust_generation=$3 AND i.trust_generation=$3 AND i.id=$4
  AND o.authority='managed' AND o.scope_kind='environment' AND o.policy_generation=env.policy_generation
  AND p.action=o.action AND p.subject_id=r.id AND p.phase='Applied' AND p.trust_generation=o.trust_generation
  AND p.base_policy_generation=o.policy_generation AND o.cancel_requested_at IS NULL AND o.phase IN ('Queued','Prepare')
  AND NOT i.restore_locked AND NOT i.upgrade_failed_locked AND i.issuance_lock_reason IS DISTINCT FROM 'cp-history-regressed'
  AND NOT EXISTS (SELECT FROM recovery_states recovery WHERE recovery.stage<>'unlocked')
  AND m.revoked_at IS NULL AND u.disabled_at IS NULL AND pg.runtime='docker'
  AND (s.id=o.authority_ref AND p.actor_id=u.id AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
       AND s.credential_generation=u.credential_generation AND s.trust_generation=i.trust_generation
    OR k.id=o.authority_ref AND p.actor_id=k.id AND k.revoked_at IS NULL AND k.expires_at>clock_timestamp()
       AND k.credential_generation=u.credential_generation AND k.trust_generation=i.trust_generation
       AND 'routes:write'=ANY(k.scope_names) AND (k.kind<>'ai' OR (NOT g.ai_write_disabled AND 'routes'=ANY(k.toolsets)))
       AND (k.project_id IS NULL OR k.project_id=o.project_id) AND (k.environment_id IS NULL OR k.environment_id=o.environment_id)
       AND (k.application_id IS NULL OR k.application_id=r.application_id))
  AND (a.id IS NULL OR (a.active AND a.provider_type='cloudflare' AND v.purpose='provider-cloudflare'))
  AND ((o.action='planRouteSet' AND (r.pending_change='exposure-change'
       OR (r.pending_change='dns-change' AND r.dns_mode='managed')))
    OR (o.action='planRouteDelete' AND r.pending_change='delete' AND (r.dns_mode='managed' OR r.exposure_mode='tunnel')))`

type routeNetworkRow struct {
	project, environment, group, route, account, tunnel, nextTunnel   pgtype.UUID
	secret, credential                                                pgtype.UUID
	host, from, to, pending, accountName, remote, nextRemote, purpose string
	generation                                                        int64
	managed                                                           bool
	digest, raw                                                       []byte
}

func (store *Store) loadRouteNetworkWork(ctx context.Context, tx pgx.Tx, key ports.StepKey) (ports.RouteNetworkWork, error) {
	if err := bindRoutePrincipal(ctx, tx, key); err != nil {
		return ports.RouteNetworkWork{}, err
	}
	var row routeNetworkRow
	err := tx.QueryRow(ctx, routeNetworkSource, postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)),
		signedStepGeneration(uint64(key.TrustGeneration)), postgresID(store.installation)).Scan(
		&row.project, &row.environment, &row.group, &row.route, &row.host, &row.generation, &row.from, &row.to, &row.pending,
		&row.managed, &row.account, &row.tunnel, &row.nextTunnel, &row.accountName, &row.remote, &row.nextRemote,
		&row.secret, &row.credential, &row.purpose, &row.digest, &row.raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return ports.RouteNetworkWork{}, errcode.ROUTE002
	}
	if err != nil {
		return ports.RouteNetworkWork{}, databaseError("could not resolve route network approval", err)
	}
	value, err := row.work(key)
	if err != nil || !value.Managed {
		return value, err
	}
	var zone string
	err = tx.QueryRow(ctx, `SELECT zone_name FROM provider_zones WHERE org_id=$1 AND account_id=$2 AND zone_id=$3`,
		postgresID(key.OrganizationID), postgresID(value.Account), value.Input.Zone).Scan(&zone)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && value.Host != zone && !strings.HasSuffix(value.Host, "."+zone) {
		return ports.RouteNetworkWork{}, errcode.DNS001
	}
	return value, databaseError("could not validate approved route zone", err)
}

func (row routeNetworkRow) work(key ports.StepKey) (ports.RouteNetworkWork, error) {
	var approved struct {
		Transition ports.RouteNetworkInput `json:"routeTransition"`
		Cleanup    ports.RouteNetworkInput `json:"routeCleanup"`
		DNSChange  ports.RouteNetworkInput `json:"routeDNSChange"`
	}
	if row.generation < 1 || len(row.digest) != len(work.Digest{}) || json.Unmarshal(row.raw, &approved) != nil {
		return ports.RouteNetworkWork{}, errcode.ROUTE002
	}
	deleting, dnsOnly := row.pending == "delete", row.pending == "dns-change"
	input := approved.Transition
	switch {
	case deleting:
		input = approved.Cleanup
	case dnsOnly:
		input = approved.DNSChange
	}
	if input.Generation != work.Generation(row.generation) || key.Step != 1 ||
		(row.from == "tunnel" && row.remote == "") || (row.to == "tunnel" && row.nextRemote == "") {
		return ports.RouteNetworkWork{}, errcode.ROUTE002
	}
	expectedCredential := ports.SecretVersionRef{SecretID: row.secret.Bytes, VersionID: row.credential.Bytes, Purpose: ports.SecretPurpose(row.purpose)}
	if input.Credential != expectedCredential {
		return ports.RouteNetworkWork{}, errcode.SECRET001
	}
	if row.managed != (input.Zone != "") || (!row.managed && (len(input.Before) != 0 || len(input.After) != 0)) ||
		(row.managed && !row.account.Valid) || ((deleting || dnsOnly) && len(input.After) != 0) {
		return ports.RouteNetworkWork{}, errcode.DNS001
	}
	return ports.RouteNetworkWork{
		Completion: ports.RouteCompletion{Organization: key.OrganizationID, Operation: key.OperationID, Route: row.route.Bytes,
			PlanDigest: work.Digest(row.digest), Generation: input.Generation, Trust: key.TrustGeneration},
		Project: row.project.Bytes, Environment: row.environment.Bytes, Group: row.group.Bytes, Host: row.host, From: row.from, To: row.to,
		Managed: row.managed, Delete: deleting, DNSOnly: dnsOnly, Account: row.account.Bytes, Tunnel: row.tunnel.Bytes, NextTunnel: row.nextTunnel.Bytes,
		ProviderAccount: row.accountName, RemoteTunnel: ports.ProviderTunnelRef(row.remote), NextRemote: ports.ProviderTunnelRef(row.nextRemote), Input: input,
	}, nil
}

func (store *Store) ReadRouteNetworkProgress(ctx context.Context, fence ports.LeaseFence, approved ports.RouteNetworkWork) (ports.RouteNetworkProgress, error) {
	var progress ports.RouteNetworkProgress
	err := store.inWorkerRouteNetworkTx(ctx, fence, approved, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var err error
		progress, err = loadRouteNetworkProgress(ctx, tx, approved)
		return err
	})
	return progress, err
}

// BeginRouteProviderAttempt revalidates the route and lease before authorizing provider writes.
func (store *Store) BeginRouteProviderAttempt(ctx context.Context, fence ports.LeaseFence, approved ports.RouteNetworkWork) (ports.ProviderSendCheck, error) {
	var send providerSendApproval
	err := store.inWorkerRouteNetworkTx(ctx, fence, approved, func(tx pgx.Tx, q *sqlgen.Queries) error {
		var locked bool
		err := tx.QueryRow(ctx, "SELECT issuance_locked FROM installations WHERE id=$1",
			postgresID(store.installation)).Scan(&locked)
		if err != nil {
			return databaseError("could not read route provider issuance lock", err)
		}
		if locked {
			return ErrWritesLocked
		}
		if _, err := markProviderAttempt(ctx, q, fence.Key); err != nil {
			return err
		}
		return send.bind(ctx, tx, store.installation, fence.Key.OrganizationID, approved.Account)
	})
	if err != nil {
		return nil, err
	}
	return send.committed(store), nil
}

func (store *Store) inWorkerRouteNetworkTx(ctx context.Context, fence ports.LeaseFence, approved ports.RouteNetworkWork,
	run func(pgx.Tx, *sqlgen.Queries) error) error {
	return store.inWorkerTx(ctx, fence.Key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		step, err := store.lockStep(ctx, q, fence.Key)
		if err != nil {
			return err
		}
		if step.AgentID.Valid || !sameLease(step, fence) {
			return ErrFenceLost
		}
		current, err := store.loadRouteNetworkWork(ctx, tx, fence.Key)
		if err != nil {
			return err
		}
		actual, err := current.Digest()
		if err != nil {
			return err
		}
		proposed, err := approved.Digest()
		if err != nil {
			return err
		}
		if actual != fence.WorkDigest || proposed != fence.WorkDigest {
			return errcode.ROUTE002
		}
		return run(tx, q)
	})
}

func routeEventSource(op ports.OperationID) string { return "operations/" + work.ID(op).String() }

func loadRouteNetworkProgress(ctx context.Context, tx pgx.Tx, w ports.RouteNetworkWork) (ports.RouteNetworkProgress, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT payload FROM domain_events WHERE org_id=$1 AND project_id=$2 AND environment_id=$3
		AND event_type=$4 AND source=$5 AND payload->>'generation'=$6::bigint::text AND payload->>'planDigest'=encode($7::bytea,'hex')
		ORDER BY (payload->>'sequence')::bigint DESC LIMIT 1`,
		postgresID(w.Completion.Organization), postgresID(w.Project), postgresID(w.Environment), routeNetworkEvent, routeEventSource(w.Completion.Operation),
		signedStepGeneration(uint64(w.Completion.Generation)), w.Completion.PlanDigest[:]).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return ports.RouteNetworkProgress{}, nil
	}
	if err != nil {
		return ports.RouteNetworkProgress{}, databaseError("could not read route transition progress", err)
	}
	var progress ports.RouteNetworkProgress
	if json.Unmarshal(raw, &progress) != nil || progress.Sequence == 0 {
		return ports.RouteNetworkProgress{}, errcode.ROUTE002
	}
	return progress, nil
}

func (store *Store) SaveRouteNetworkProgress(ctx context.Context, fence ports.LeaseFence, work ports.RouteNetworkWork,
	prior, next ports.RouteNetworkProgress) error {
	if next.Sequence != prior.Sequence+1 || next.Sequence > math.MaxInt64 {
		return errcode.ROUTE002
	}
	return store.inWorkerRouteNetworkTx(ctx, fence, work, func(tx pgx.Tx, q *sqlgen.Queries) error {
		current, err := loadRouteNetworkProgress(ctx, tx, work)
		if err != nil {
			return err
		}
		if !sameRouteNetworkProgress(current, prior) {
			return ErrFenceLost
		}
		if next.Sequence > 1 && next.Phase == prior.Phase && next.VerifyBy.Equal(prior.VerifyBy) &&
			next.RetireAt.Equal(prior.RetireAt) && slices.Equal(next.Records, prior.Records) {
			return deferRouteNetwork(ctx, q, fence)
		}
		if err := appendRouteNetworkProgress(ctx, tx, work, next); err != nil {
			return err
		}
		return settleRouteNetworkPhase(ctx, tx, q, fence, work, next)
	})
}

func sameRouteNetworkProgress(a, b ports.RouteNetworkProgress) bool {
	return a.Sequence == b.Sequence && a.Phase == b.Phase && a.VerifyBy.Equal(b.VerifyBy) && a.RetireAt.Equal(b.RetireAt) &&
		slices.Equal(a.Records, b.Records)
}

func appendRouteNetworkProgress(ctx context.Context, tx pgx.Tx, w ports.RouteNetworkWork, next ports.RouteNetworkProgress) error {
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO domain_events (org_id,project_id,environment_id,id,event_type,source,occurred_at,payload)
		VALUES ($1,$2,$3,gen_random_uuid(),$4,$5,clock_timestamp(),$6::jsonb||jsonb_build_object(
			 'generation',$7::bigint,'planDigest',encode($8::bytea,'hex'),'routeId',$9::text,'to',$10::text,'kind',$11::text))`,
		postgresID(w.Completion.Organization), postgresID(w.Project), postgresID(w.Environment), routeNetworkEvent, routeEventSource(w.Completion.Operation),
		raw, signedStepGeneration(uint64(w.Completion.Generation)), w.Completion.PlanDigest[:], w.Completion.Route.String(), w.To, routeNetworkKind(w))
	return databaseError("could not record route transition progress", err)
}

func routeNetworkKind(w ports.RouteNetworkWork) string {
	switch {
	case w.Delete:
		return "delete"
	case w.DNSOnly:
		return "dns-change"
	default:
		return "exposure-change"
	}
}
