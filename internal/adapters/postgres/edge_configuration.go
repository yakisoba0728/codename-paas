package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type EdgeConfiguration struct {
	Plans           *PlanStore
	RouteTXT        ports.VerifyRouteTXT
	RouteWork       runtime.RouteWorkEncoder
	RouteTransition ports.RouteTransitionChecker
	// K Gateway routes (D-029 supplement). Without both, a K group route plan
	// is E-RUN-001.
	KubernetesRouteWork runtime.KubernetesRouteWorkEncoder
	KubernetesRoute     ports.KubernetesRouteCapabilityChecker
}

type configurationReview struct {
	expected    work.Generation
	stale       bool
	subjectKind string
	differences []ports.PlanDifferenceRecord
}

type configurationSubject struct {
	id                                        work.ID
	generation                                int64
	kind, name, providerType, externalAccount string
}

type notificationConfiguration struct {
	Name           string
	Endpoint       string
	EventTypes     []string
	CredentialRef  *work.ID
	BaseGeneration int64
}

type providerConfiguration struct {
	Name           string
	BaseGeneration int64
	Spec           struct {
		Type          string
		AccountID     string
		CredentialRef work.ID
		ZoneRefs      []string
		AllowedTags   []string
	}
}

func (s *PlanStore) ConfigurationTarget(ctx context.Context, scope ports.TenantScope, action model.Action, name string) (work.ID, error) {
	var target work.ID
	err := s.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		rows, err := s.InTenant(tx)
		if err != nil {
			return err
		}
		r := rows.(*planRows)
		resource := ports.ScopedResource{Scope: scope.Ref()}
		access, _, err := r.access(ctx, scope.Subject(), resource)
		if err != nil {
			return err
		}
		rule, _ := policy.Lookup(action)
		if _, err := policy.Evaluate(access, scope.Subject(), action, resource,
			ports.PolicySnapshot{Generation: access.Generation, Risk: rule.Risk}, false); err != nil {
			return err
		}
		if action == "planTunnelConnect" {
			target, err = namedTunnelTarget(ctx, r.tenantTx, name)
			return err
		}
		if action == "planRouteSet" {
			target, err = routeConfigurationTarget(ctx, r.tenantTx, name)
			return err
		}
		subject, err := edgeConfigurationSubject(ctx, r.tenantTx, action, name)
		target = subject.id
		return err
	})
	return target, err
}

func edgeConfigurationSubject(ctx context.Context, tx *tenantTx, action model.Action, name string) (configurationSubject, error) {
	subject := configurationSubject{name: name}
	var err error
	switch string(action) {
	case "planNotificationSet":
		var row sqlgen.NotificationPlanSubjectRow
		row, err = tx.queries.NotificationPlanSubject(ctx, sqlgen.NotificationPlanSubjectParams{OrgID: tx.org(), Name: name})
		subject.id, subject.generation, subject.kind = row.ID.Bytes, row.Generation, "notification"
	case "planProviderAccountConnect":
		var row sqlgen.ProviderAccountPlanSubjectRow
		row, err = tx.queries.ProviderAccountPlanSubject(ctx, sqlgen.ProviderAccountPlanSubjectParams{OrgID: tx.org(), Name: name})
		subject.id, subject.generation, subject.kind = row.ID.Bytes, row.Generation, "ProviderAccount"
		subject.providerType, subject.externalAccount = row.ProviderType, row.ProviderAccountID
	default:
		return subject, errcode.AUTH002
	}
	if errors.Is(err, pgx.ErrNoRows) {
		// The name is unique in its organization. A stable ID keeps a replay
		// bound to the same target after applying a create.
		digest := sha256.Sum256([]byte("codename/configuration/v1/" + tx.session.scope.Ref().OrganizationID.String() +
			"/" + string(action) + "/" + name))
		subject.id = work.ID(digest[:16])
		subject.id[6] = subject.id[6]&0x0f | 0x80
		subject.id[8] = subject.id[8]&0x3f | 0x80
		return subject, nil
	}
	return subject, databaseError("could not resolve configuration subject", err)
}

func (s EdgeConfiguration) Evaluate(ctx context.Context, tx ports.TenantTx, action model.Action,
	resource ports.ScopedResource, input json.RawMessage) (PlanEvaluation, error) {
	db, err := apiTenantTx(tx, resource.Scope)
	if err != nil {
		return PlanEvaluation{}, err
	}
	if action == "planTunnelConnect" || action == "planTunnelRotate" || action == "planTunnelDelete" {
		return tunnelPlanBoundary(ctx, db, action, resource, input)
	}
	if action == "planRouteSet" || action == "planRouteDelete" {
		return s.routePlanBoundary(ctx, db, action, resource, input)
	}
	if action == "planSpecApply" || action == "planImportBundle" {
		return evaluateSpecification(ctx, db, action, resource, input)
	}
	var subject configurationSubject
	var expected int64
	switch string(action) {
	case "planNotificationTest":
		return evaluateNotificationTest(ctx, db, resource, input)
	case "planNotificationSet":
		var request notificationConfiguration
		if err := json.Unmarshal(input, &request); err != nil {
			return PlanEvaluation{}, errcode.REQ006
		}
		subject, err = evaluateNotification(ctx, db, request)
		expected = request.BaseGeneration
	case "planProviderAccountConnect":
		var request providerConfiguration
		if err := json.Unmarshal(input, &request); err != nil {
			return PlanEvaluation{}, errcode.REQ006
		}
		subject, err = evaluateProviderAccount(ctx, db, request)
		expected = request.BaseGeneration
	default:
		return PlanEvaluation{}, errcode.AUTH002
	}
	if err != nil {
		return PlanEvaluation{}, err
	}
	if expected < 0 || subject.id != resource.Resource.ID {
		return PlanEvaluation{}, errcode.PLAN003
	}
	change := "replace"
	if expected == 0 {
		change = "add"
	}
	db.configurationReview = &configurationReview{
		expected: work.Generation(expected), subjectKind: subject.kind,
		differences: []ports.PlanDifferenceRecord{{Component: subject.kind + "/" + subject.name, Change: change}},
	}
	resource.Resource.Generation = work.Generation(unsignedCounter(subject.generation))
	return PlanEvaluation{Resource: resource, SubjectName: subject.name, Risk: model.RiskSensitive,
		Changes: []plans.ChangeUnit{{Target: subject.id, Transition: action}}}, nil
}

func evaluateNotification(ctx context.Context, tx *tenantTx, req notificationConfiguration) (configurationSubject, error) {
	_, err := ports.ApproveDestination(req.Endpoint)
	if err != nil ||
		len(req.EventTypes) == 0 || len(req.EventTypes) > 32 || duplicateScopeEntries(req.EventTypes) {
		return configurationSubject{}, errcode.REQ006
	}
	for _, event := range req.EventTypes {
		if !strings.HasPrefix(event, "example.codename.") {
			return configurationSubject{}, errcode.REQ006
		}
	}
	if req.CredentialRef != nil {
		if err := configurationCredential(ctx, tx, *req.CredentialRef, "notification"); err != nil {
			return configurationSubject{}, err
		}
	}
	return edgeConfigurationSubject(ctx, tx, "planNotificationSet", req.Name)
}

func evaluateProviderAccount(ctx context.Context, tx *tenantTx, req providerConfiguration) (configurationSubject, error) {
	spec := req.Spec
	switch spec.Type {
	case "cloudflare":
		if len(spec.AllowedTags) != 0 || duplicateScopeEntries(spec.ZoneRefs) {
			return configurationSubject{}, errcode.REQ006
		}
	case "tailscale":
		if len(spec.ZoneRefs) != 0 || duplicateScopeEntries(spec.AllowedTags) {
			return configurationSubject{}, errcode.REQ006
		}
	default:
		return configurationSubject{}, errcode.REQ006
	}
	if err := configurationCredential(ctx, tx, spec.CredentialRef, "provider-"+spec.Type); err != nil {
		return configurationSubject{}, err
	}
	subject, err := edgeConfigurationSubject(ctx, tx, "planProviderAccountConnect", req.Name)
	if err != nil {
		return subject, err
	}
	if err := tx.checkProviderReconnect(ctx, subject.id); err != nil {
		return subject, err
	}
	if subject.generation == 0 {
		return subject, nil
	}
	if subject.providerType != spec.Type || subject.externalAccount != spec.AccountID {
		return subject, errcode.REQ006
	}
	allowed, err := tx.queries.PreservesProviderAccountScope(ctx, sqlgen.PreservesProviderAccountScopeParams{
		OrgID: tx.org(), AccountID: postgresID(subject.id), ApprovedZones: append([]string{}, spec.ZoneRefs...),
		ApprovedTags: append([]string{}, spec.AllowedTags...),
	})
	if err != nil {
		return subject, databaseError("could not validate existing provider scope", err)
	}
	if !allowed.Valid || !allowed.Bool {
		return subject, errcode.PROVIDER001
	}
	return subject, nil
}

func (tx *tenantTx) checkProviderReconnect(ctx context.Context, account work.ID) error {
	scope := tx.session.scope.Ref()
	if err := tx.queries.ShareTrustLock(ctx, postgresID(scope.InstallationID)); err != nil {
		return databaseError("could not lock provider approval trust", err)
	}
	ref := recovery.TargetRef{Kind: recovery.ProviderTarget, Organization: scope.OrganizationID, ID: account}
	if err := lockRecoveryTarget(ctx, tx.raw, scope.InstallationID, ref); err != nil {
		return err
	}
	revoked, err := providerAccountRevoked(ctx, tx.raw, scope.InstallationID, scope.OrganizationID, account)
	if err != nil {
		return databaseError("could not check provider revocation", err)
	}
	if revoked {
		if tx.applyingPlan {
			return errcode.PLAN003
		}
		return errcode.RES002
	}
	return nil
}

func duplicateScopeEntries(values []string) bool {
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	return len(slices.Compact(sorted)) != len(values)
}

func configurationCredential(ctx context.Context, tx *tenantTx, ref work.ID, purpose string) error {
	id, err := tx.queries.ScopedConfigurationCredential(ctx, sqlgen.ScopedConfigurationCredentialParams{
		OrgID: tx.org(), ID: postgresID(ref), Purpose: purpose,
	})
	if err == nil && id.Valid {
		return nil
	}
	return errorsOrNotFoundCode(err, "could not verify configuration credential")
}

func errorsOrNotFoundCode(err error, message string) error {
	if err == nil || errors.Is(err, pgx.ErrNoRows) {
		return errcode.RES001
	}
	return databaseError(message, err)
}

func (s EdgeConfiguration) Lookup(action model.Action) (ports.PlanHandler, bool) {
	switch string(action) {
	case "planSpecApply", "planImportBundle":
		return s.applySpecification, true
	case "planRouteSet":
		return s.applyRouteSet, true
	case "planTunnelConnect", "planTunnelRotate", "planTunnelDelete":
		return s.applyTunnelPlan, true
	case "planRouteDelete":
		return s.applyRouteDelete, true
	case "planNotificationSet":
		return s.setNotification, true
	case "planNotificationTest":
		return acceptNotificationTest, true
	case "planProviderAccountConnect":
		return s.bindProviderAccount, true
	default:
		return nil, false
	}
}

func configurationInput[T any](ctx context.Context, s EdgeConfiguration, tx ports.TenantTx, plan model.ChangePlan) (*tenantTx, plans.Metadata, T, error) {
	var input T
	db, err := apiTenantTx(tx, plan.Scope)
	if err != nil {
		return nil, plans.Metadata{}, input, err
	}
	rows, err := s.Plans.InTenant(tx)
	if err != nil {
		return nil, plans.Metadata{}, input, err
	}
	meta, err := rows.Metadata(ctx, plan.ID)
	if err != nil {
		return nil, meta, input, err
	}
	if err := json.Unmarshal(meta.Input, &input); err != nil {
		return nil, meta, input, errcode.PLATFORM001
	}
	return db, meta, input, nil
}

func (s EdgeConfiguration) setNotification(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan) error {
	db, meta, req, err := configurationInput[notificationConfiguration](ctx, s, tx, plan)
	if err != nil {
		return err
	}
	var credential work.ID
	if req.CredentialRef != nil {
		credential = *req.CredentialRef
	}
	count, err := db.queries.SetNotificationChannel(ctx, sqlgen.SetNotificationChannelParams{
		OrgID: db.org(), ID: postgresID(meta.Resource.Resource.ID), Name: req.Name, Endpoint: req.Endpoint,
		EventTypes: req.EventTypes, CredentialVersionID: postgresID(credential), BaseGeneration: req.BaseGeneration,
	})
	return configurationWrite(count, err)
}

func (s EdgeConfiguration) bindProviderAccount(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan) error {
	db, meta, req, err := configurationInput[providerConfiguration](ctx, s, tx, plan)
	if err != nil {
		return err
	}
	count, err := db.queries.BindProviderAccount(ctx, sqlgen.BindProviderAccountParams{
		OrgID: db.org(), ID: postgresID(meta.Resource.Resource.ID), Name: req.Name, ProviderType: req.Spec.Type,
		ProviderAccountID: req.Spec.AccountID, CredentialVersionID: postgresID(req.Spec.CredentialRef),
		RequestedZoneRefs: append([]string{}, req.Spec.ZoneRefs...), RequestedTags: append([]string{}, req.Spec.AllowedTags...),
		BaseGeneration: req.BaseGeneration,
	})
	if err := configurationWrite(count, err); err != nil {
		return err
	}
	return configurationWrite(db.queries.BindProviderAccountWork(ctx, sqlgen.BindProviderAccountWorkParams{
		OrgID: db.org(), PlanID: postgresID(work.ID(plan.ID)),
	}))
}

func configurationWrite(count int64, err error) error {
	if err == nil && count != 1 {
		return errcode.PLAN003
	}
	return databaseError("could not apply configuration", err)
}

func (r configurationReview) presentation(plan model.ChangePlan) ([]byte, string, error) {
	if r.stale || r.expected != plan.BaseGeneration {
		return nil, "", errcode.PLAN003
	}
	diff, err := json.Marshal(r.differences)
	return diff, r.subjectKind, err
}

func evaluateNotificationTest(ctx context.Context, db *tenantTx, resource ports.ScopedResource, input json.RawMessage) (PlanEvaluation, error) {
	var request struct{ BaseGeneration int64 }
	if json.Unmarshal(input, &request) != nil || request.BaseGeneration < 1 {
		return PlanEvaluation{}, errcode.REQ006
	}
	target := resource.Resource.ID
	row, err := db.queries.ReadNotificationPlanTarget(ctx, sqlgen.ReadNotificationPlanTargetParams{OrgID: db.org(), ID: postgresID(target)})
	if err != nil {
		return PlanEvaluation{}, errorsOrNotFoundCode(err, "could not read notification test target")
	}
	db.configurationReview = &configurationReview{
		expected: work.Generation(request.BaseGeneration), subjectKind: "notification",
		differences: []ports.PlanDifferenceRecord{{Component: "notificationTest", Reference: target, Change: "add"}},
	}
	resource.Resource.Generation = work.Generation(unsignedCounter(row.Generation))
	return PlanEvaluation{Resource: resource, SubjectName: row.Name, Risk: model.RiskSensitive,
		Changes: []plans.ChangeUnit{{Target: target, Transition: "planNotificationTest"}}}, nil
}

// Common apply persists the approved operation and dispatch notice. The worker
// claims its delivery under a fenced lease before making the outbound request.
func acceptNotificationTest(context.Context, ports.TenantTx, model.ChangePlan) error { return nil }
