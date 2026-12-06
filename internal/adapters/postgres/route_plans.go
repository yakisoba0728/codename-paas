package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/domain/plans"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type routeChangeInput struct {
	Name           string
	BaseGeneration int64
	Spec           struct {
		Host, Service, Port string
		ApplicationRef      work.ID
		Exposure            struct {
			Mode      string
			TunnelRef *work.ID
		}
		DNS struct {
			Mode               string
			ProviderAccountRef *work.ID
		}
		Routing struct {
			Mode      string
			GroupRefs []work.ID
		}
	}
}

type routePlanState struct {
	subject sqlgen.RoutePlanSubjectRow
	service pgtype.UUID
	tunnel  pgtype.UUID
	account pgtype.UUID
	token   ports.PendingTXT
}

func routeSubject(ctx context.Context, db *tenantTx, target work.ID, name string) (sqlgen.RoutePlanSubjectRow, error) {
	ref := db.session.scope.Ref()
	return db.queries.RoutePlanSubject(ctx, sqlgen.RoutePlanSubjectParams{
		OrgID: db.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
		ID: postgresID(target), Name: pgtype.Text{String: name, Valid: name != ""},
	})
}

func newRouteIdentity(ref model.ScopeRef, name string) work.ID {
	sum := sha256.Sum256([]byte("codename/route/v1/" + ref.InstallationID.String() + "/" + ref.OrganizationID.String() +
		"/" + ref.ProjectID.String() + "/" + ref.EnvironmentID.String() + "/" + name))
	id := work.ID(sum[:16])
	id[6] = id[6]&0x0f | 0x80
	id[8] = id[8]&0x3f | 0x80
	return id
}

func routeConfigurationTarget(ctx context.Context, db *tenantTx, name string) (work.ID, error) {
	row, err := routeSubject(ctx, db, work.ID{}, name)
	if errors.Is(err, pgx.ErrNoRows) {
		return newRouteIdentity(db.session.scope.Ref(), name), nil
	}
	return row.ID.Bytes, databaseError("could not resolve route plan target", err)
}

func (s EdgeConfiguration) routePlanBoundary(ctx context.Context, db *tenantTx, action model.Action, resource ports.ScopedResource, raw json.RawMessage) (PlanEvaluation, error) {
	if db.session.scope.Kind() != work.ScopeEnvironment {
		return PlanEvaluation{}, errcode.RES001
	}
	var input routeChangeInput
	if err := json.Unmarshal(raw, &input); err != nil || input.BaseGeneration < 0 {
		return PlanEvaluation{}, errcode.REQ006
	}
	target := resource.Resource.ID
	state, err := loadRoutePlanState(ctx, db, action, target, input)
	if err != nil {
		return PlanEvaluation{}, err
	}
	execution, err := s.manualRouteExecution(ctx, db, action, target, input, state)
	if err != nil {
		return PlanEvaluation{}, err
	}
	if !validRouteExecution(raw, execution) {
		return PlanEvaluation{}, errcode.PLAN003
	}
	risk, change := model.RiskSensitive, "replace"
	switch {
	case action == "planRouteDelete":
		risk, change = model.RiskDestructive, "remove"
	case input.BaseGeneration == 0:
		change = "add"
	}
	resource.Resource.Generation = work.Generation(unsignedCounter(state.subject.Generation))
	digest := work.Digest{}
	if state.token.Value != "" {
		digest = sha256.Sum256([]byte(state.token.Value + "/" + state.token.ExpiresAt.UTC().Format(time.RFC3339Nano)))
	}
	db.configurationReview = &configurationReview{
		expected: work.Generation(input.BaseGeneration), subjectKind: "Route",
		stale:       state.subject.PendingOperationID.Valid,
		differences: []ports.PlanDifferenceRecord{{Component: "Route", Reference: target, Change: change}},
	}
	return PlanEvaluation{Resource: resource, SubjectName: state.subject.Name, Risk: risk, DiffDigest: digest,
		Changes: []plans.ChangeUnit{{Target: target, Transition: action}}}, nil
}

func loadRoutePlanState(ctx context.Context, db *tenantTx, action model.Action, target work.ID, input routeChangeInput) (routePlanState, error) {
	if action == "planRouteSet" {
		return reviewRouteSet(ctx, db, target, input, true)
	}
	row, err := routeSubject(ctx, db, target, "")
	if err != nil {
		err = errorsOrNotFoundCode(err, "could not read route deletion target")
	}
	return routePlanState{subject: row}, err
}

func reviewRouteSet(ctx context.Context, db *tenantTx, id work.ID, input routeChangeInput, issue bool) (routePlanState, error) {
	var state routePlanState
	spec := input.Spec
	if len(spec.Routing.GroupRefs) == 0 || (spec.Routing.Mode == "single" && len(spec.Routing.GroupRefs) != 1) ||
		(spec.Exposure.Mode == "tunnel") != (spec.Exposure.TunnelRef != nil) {
		return state, errcode.REQ006
	}
	row, err := routeSubject(ctx, db, id, "")
	if errors.Is(err, pgx.ErrNoRows) && newRouteIdentity(db.session.scope.Ref(), input.Name) == id {
		row = sqlgen.RoutePlanSubjectRow{Name: input.Name}
	} else if err != nil {
		return state, errorsOrNotFoundCode(err, "could not read route plan subject")
	} else if row.Name != input.Name || row.Host != spec.Host {
		return state, errcode.ROUTE002
	}
	state.subject = row
	state.service, err = routePlanService(ctx, db, input)
	if err != nil {
		return state, err
	}
	if err := db.requireReplicatedRouteSet(ctx, id, state.service, input); err != nil {
		return state, err
	}
	state.tunnel, state.account, err = routeProviderRefs(ctx, db, input, row)
	if err != nil {
		return state, err
	}
	if row.Generation == 0 && spec.DNS.Mode == "manual" {
		state.token, err = routeChallengeInTx(ctx, db, spec.Host, issue)
	}
	return state, err
}

func routePlanService(ctx context.Context, db *tenantTx, input routeChangeInput) (pgtype.UUID, error) {
	ref, spec := db.session.scope.Ref(), input.Spec
	groups := make([]pgtype.UUID, 0, len(spec.Routing.GroupRefs))
	seen := make(map[work.ID]struct{}, len(spec.Routing.GroupRefs))
	for _, id := range spec.Routing.GroupRefs {
		if _, duplicate := seen[id]; duplicate || id == (work.ID{}) {
			return pgtype.UUID{}, errcode.REQ006
		}
		seen[id] = struct{}{}
		groups = append(groups, postgresID(id))
	}
	service, err := db.queries.RoutePlanServicePort(ctx, sqlgen.RoutePlanServicePortParams{
		OrgID: db.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
		ApplicationID: postgresID(spec.ApplicationRef), Name: spec.Service, Port: spec.Port, Groups: groups,
	})
	if err != nil {
		return service, errorsOrNotFoundCode(err, "could not associate route with service port")
	}
	if spec.Exposure.Mode == "edge" || spec.Exposure.Mode == "tunnel" {
		if err := db.requireRouteEdges(ctx, groups); err != nil {
			return service, err
		}
	}
	return service, nil
}

// requireReplicatedRouteSet refuses, before approval, a tunnel route or a
// second route for a Docker placement with more than one replica. The rollout
// shifts such a placement slot by slot with one edge route only.
func (db *tenantTx) requireReplicatedRouteSet(ctx context.Context, route work.ID, service pgtype.UUID, input routeChangeInput) error {
	groups := make([]pgtype.UUID, 0, len(input.Spec.Routing.GroupRefs))
	for _, id := range input.Spec.Routing.GroupRefs {
		groups = append(groups, postgresID(id))
	}
	var refused bool
	err := db.raw.QueryRow(ctx, `
SELECT EXISTS (
    SELECT FROM placements p
    JOIN placement_groups g ON (g.org_id,g.id)=(p.org_id,p.group_id)
    WHERE p.org_id=$1 AND p.service_id=$2 AND p.group_id=ANY($3::uuid[]) AND g.runtime='docker'
      AND p.archived_at IS NULL AND p.desired_replicas > 1
      AND ($4 OR EXISTS (
          SELECT FROM routes r
          WHERE (r.org_id,r.application_id,r.service_id,r.selected_group_id)=(p.org_id,p.application_id,p.service_id,p.group_id)
            AND r.id<>$5))
)`, db.org(), service, groups, input.Spec.Exposure.Mode == "tunnel", postgresID(route)).Scan(&refused)
	if err != nil {
		return databaseError("could not check the route set of replicated placements", err)
	}
	if refused {
		return errReplicatedRouteSet
	}
	return nil
}

func (db *tenantTx) requireRouteEdges(ctx context.Context, groups []pgtype.UUID) error {
	var missing bool
	err := db.raw.QueryRow(ctx, `
SELECT EXISTS (
    SELECT FROM placement_groups g
    WHERE g.org_id=$1 AND g.id=ANY($2::uuid[]) AND g.runtime='docker'
      AND NOT EXISTS (SELECT `+dockerGroupEdgeTargets+`)
)`, db.org(), groups).Scan(&missing)
	if err != nil {
		return databaseError("could not check route groups' edge servers", err)
	}
	if missing {
		return errcode.RUN002
	}
	return nil
}

func routeProviderRefs(ctx context.Context, db *tenantTx, input routeChangeInput, row sqlgen.RoutePlanSubjectRow) (tunnel, account pgtype.UUID, err error) {
	spec := input.Spec
	if spec.DNS.ProviderAccountRef != nil {
		account = postgresID(*spec.DNS.ProviderAccountRef)
	}
	if spec.Exposure.TunnelRef != nil {
		if len(spec.Routing.GroupRefs) != 1 {
			return tunnel, account, errcode.REQ006
		}
		tunnel = postgresID(*spec.Exposure.TunnelRef)
		tunnelAccount, err := db.queries.RoutePlanTunnel(ctx, sqlgen.RoutePlanTunnelParams{
			OrgID: db.org(), ID: tunnel, GroupID: postgresID(spec.Routing.GroupRefs[0]),
		})
		if err != nil {
			return tunnel, account, errorsOrNotFoundCode(err, "could not associate route with a connected tunnel")
		}
		if account.Valid && account != tunnelAccount {
			return tunnel, account, errcode.ROUTE002
		}
		account = tunnelAccount
	}
	if spec.DNS.Mode == "managed" {
		if spec.DNS.ProviderAccountRef == nil || (spec.Exposure.Mode == "edge" && !row.HasOrigin) {
			return tunnel, account, errcode.ROUTE002
		}
		_, err := db.queries.RoutePlanManagedZone(ctx, sqlgen.RoutePlanManagedZoneParams{OrgID: db.org(), AccountID: account, Host: spec.Host})
		if err != nil {
			return tunnel, account, errorsOrNotFoundCode(err, "could not associate route with an approved DNS zone")
		}
	}
	if row.Generation > 0 && row.ExposureMode != spec.Exposure.Mode && row.DnsMode == "managed" && row.AccountID != account {
		return tunnel, account, errcode.ROUTE002
	}
	return tunnel, account, nil
}

func routeChallengeInTx(ctx context.Context, db *tenantTx, host string, issue bool) (ports.PendingTXT, error) {
	if len("_codename-verify."+host) > 253 || host == "" || !strings.Contains(host, ".") {
		return ports.PendingTXT{}, errcode.REQ006
	}
	row, err := db.queries.RoutePlanChallenge(ctx, sqlgen.RoutePlanChallengeParams{OrgID: db.org(), Host: host})
	if err == nil {
		return ports.PendingTXT{Value: row.Token, ExpiresAt: row.ExpiresAt.Time}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return ports.PendingTXT{}, databaseError("could not read pending route proof", err)
	}
	if !issue {
		return ports.PendingTXT{}, errcode.ROUTE002
	}
	newRow, err := db.queries.RotateRoutePlanChallenge(ctx, sqlgen.RotateRoutePlanChallengeParams{
		OrgID: db.org(), Host: host, Token: rand.Text(),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return routeChallengeInTx(ctx, db, host, false)
	}
	return ports.PendingTXT{Value: newRow.Token, ExpiresAt: newRow.ExpiresAt.Time}, databaseError("could not issue pending route proof", err)
}

func lockEnvironmentConfiguration(ctx context.Context, db *tenantTx) error {
	ref := db.session.scope.Ref()
	_, err := db.queries.LockEnvironmentConfiguration(ctx, sqlgen.LockEnvironmentConfigurationParams{
		OrgID: db.org(), ProjectID: postgresID(ref.ProjectID), ID: postgresID(ref.EnvironmentID),
	})
	if err != nil {
		return errorsOrNotFoundCode(err, "could not lock environment configuration")
	}
	return nil
}

type routeProofKey struct{}

type observedRouteProof struct {
	claim      ports.HostClaim
	token      ports.PendingTXT
	validUntil time.Time
	err        error
}

const routeObservationTTL = 5 * time.Second

func (s EdgeConfiguration) PrepareRouteApply(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan,
	meta plans.Metadata) (func(context.Context) context.Context, error) {
	var input routeChangeInput
	if err := json.Unmarshal(meta.Input, &input); err != nil {
		return nil, errcode.REQ006
	}
	if input.Spec.DNS.Mode != "manual" || s.RouteTXT == nil {
		return nil, nil
	}
	db := tx.(*tenantTx)
	token, err := routeChallengeInTx(ctx, db, input.Spec.Host, false)
	if err != nil {
		return nil, err
	}
	claim := routeClaim(plan.Scope, meta.Resource.Resource.ID, input.Spec.Host)
	return func(ctx context.Context) context.Context {
		probe, cancel := context.WithTimeout(ctx, routeObservationTTL)
		defer cancel()
		err := s.RouteTXT(probe, claim, token, time.Now().UTC())
		if err == nil && probe.Err() != nil {
			err = errcode.ROUTE002
		}
		return context.WithValue(ctx, routeProofKey{}, observedRouteProof{
			claim: claim, token: token, validUntil: time.Now().Add(routeObservationTTL), err: err,
		})
	}, nil
}

func routeClaim(ref model.ScopeRef, target work.ID, host string) ports.HostClaim {
	return ports.HostClaim{Host: runtime.ApprovedHostname(host), Route: target, Organization: ref.OrganizationID,
		Installation: ref.InstallationID}
}

func (s EdgeConfiguration) applyRouteSet(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan) error {
	db, meta, input, err := configurationInput[routeChangeInput](ctx, s, tx, plan)
	if err != nil {
		return err
	}
	if err := lockEnvironmentConfiguration(ctx, db); err != nil {
		return err
	}
	target := meta.Resource.Resource.ID
	state, err := reviewRouteSet(ctx, db, target, input, false)
	if err != nil {
		return err
	}
	execution, err := s.manualRouteExecution(ctx, db, "planRouteSet", target, input, state)
	if err != nil {
		return err
	}
	if !validRouteExecution(meta.Input, execution) {
		return errcode.PLAN003
	}
	if state.subject.Generation == 0 {
		return createApprovedRoute(ctx, db, target, input, state)
	}
	base := signedStepGeneration(uint64(plan.BaseGeneration))
	direct := s.RouteWork != nil && simpleManualRoute(input, state.subject)
	profileChange := state.subject.ExposureMode != input.Spec.Exposure.Mode
	kubernetes, err := routeOnKubernetes(ctx, db, "planRouteSet", input, state.subject)
	if err != nil {
		return err
	}
	if kubernetes {
		// The plan admitted only an unchanged K group, edge and manual DNS. The
		// Docker route transition review does not apply to a cluster target.
		direct = true
		err = checkRouteChange(ctx, db, target, base, false, nil)
	} else {
		err = s.checkRouteSet(ctx, db, target, base, profileChange, direct)
	}
	if err != nil {
		return err
	}
	if direct {
		return configurationWrite(db.queries.ApplyManualEdgeRoute(ctx, sqlgen.ApplyManualEdgeRouteParams{
			OrgID: db.org(), PlanID: postgresID(work.ID(plan.ID)), BaseGeneration: base,
			ApplicationID: postgresID(input.Spec.ApplicationRef), ServiceID: state.service, PortName: input.Spec.Port,
			GroupID: postgresID(input.Spec.Routing.GroupRefs[0]),
		}))
	}
	return stageRouteSet(ctx, db, plan.ID, target, base, input, state)
}

func stageRouteSet(ctx context.Context, db *tenantTx, plan model.PlanID, target work.ID, generation int64,
	input routeChangeInput, state routePlanState) error {
	params := sqlgen.StageApprovedRouteChangeParams{OrgID: db.org(), PlanID: postgresID(work.ID(plan)),
		RouteID: postgresID(target), BaseGeneration: generation, ChangeKind: pgtype.Text{String: "dns-change", Valid: true}}
	if state.subject.ExposureMode != input.Spec.Exposure.Mode {
		params.ChangeKind.String = "exposure-change"
		params.ExposureMode = pgtype.Text{String: input.Spec.Exposure.Mode, Valid: true}
		params.TunnelID, params.AccountID = state.tunnel, state.account
	}
	return configurationWrite(db.queries.StageApprovedRouteChange(ctx, params))
}

func createApprovedRoute(ctx context.Context, db *tenantTx, target work.ID, input routeChangeInput, state routePlanState) error {
	ref, spec := db.session.scope.Ref(), input.Spec
	claim := routeClaim(ref, target, spec.Host)
	binding := routeHostBinding{db}
	if current, err := binding.Lookup(ctx, claim.Host); err != nil || current != (ports.HostClaim{}) {
		return errcode.New(errcode.ROUTE001, err)
	}
	if spec.DNS.Mode == "manual" {
		proof, _ := ctx.Value(routeProofKey{}).(observedRouteProof)
		if proof.claim != claim || proof.token != state.token || !time.Now().Before(proof.validUntil) {
			return errcode.ROUTE002
		}
		if proof.err != nil {
			return proof.err
		}
	}
	if err := binding.Reserve(ctx, claim, state.token); err != nil {
		return err
	}
	project, env, route := postgresID(ref.ProjectID), postgresID(ref.EnvironmentID), postgresID(target)
	if err := configurationWrite(db.queries.InsertApprovedRoute(ctx, sqlgen.InsertApprovedRouteParams{
		OrgID: db.org(), ProjectID: project, EnvironmentID: env, ID: route, Name: input.Name, Host: spec.Host,
		ApplicationID: postgresID(spec.ApplicationRef), ServiceID: state.service, PortName: spec.Port,
		ExposureMode: spec.Exposure.Mode, DnsMode: spec.DNS.Mode, RoutingMode: spec.Routing.Mode,
		SelectedGroupID: postgresID(spec.Routing.GroupRefs[0]), TunnelID: state.tunnel, AccountID: state.account,
	})); err != nil {
		return err
	}
	for _, id := range spec.Routing.GroupRefs {
		if err := db.queries.AddApprovedRouteGroup(ctx, sqlgen.AddApprovedRouteGroupParams{
			OrgID: db.org(), ProjectID: project, EnvironmentID: env, RouteID: route, GroupID: postgresID(id),
		}); err != nil {
			return databaseError("could not record approved route group", err)
		}
	}
	return nil
}

func (s EdgeConfiguration) applyRouteDelete(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan) error {
	db, meta, input, err := configurationInput[routeChangeInput](ctx, s, tx, plan)
	if err != nil {
		return err
	}
	if err := lockEnvironmentConfiguration(ctx, db); err != nil {
		return err
	}
	if err := checkRouteChange(ctx, db, meta.Resource.Resource.ID, signedStepGeneration(uint64(plan.BaseGeneration)), false, nil); err != nil {
		return err
	}
	state, err := loadRoutePlanState(ctx, db, "planRouteDelete", meta.Resource.Resource.ID, input)
	if err != nil {
		return err
	}
	kubernetes, err := routeOnKubernetes(ctx, db, "planRouteDelete", input, state.subject)
	if err != nil {
		return err
	}
	if kubernetes {
		execution, err := s.kubernetesRouteExecution(ctx, db, "planRouteDelete", meta.Resource.Resource.ID, input, state)
		if err != nil {
			return err
		}
		if !validRouteExecution(meta.Input, execution) {
			return errcode.PLAN003
		}
		if len(execution.CanonicalInput) == 0 {
			return deleteUnissuedKubernetesRoute(ctx, db, plan, meta.Resource.Resource.ID)
		}
	}
	return configurationWrite(db.queries.StageApprovedRouteChange(ctx, sqlgen.StageApprovedRouteChangeParams{
		OrgID: db.org(), PlanID: postgresID(work.ID(plan.ID)), BaseGeneration: signedStepGeneration(uint64(plan.BaseGeneration)),
		RouteID: postgresID(meta.Resource.Resource.ID), ChangeKind: pgtype.Text{String: "delete", Valid: true},
	}))
}
