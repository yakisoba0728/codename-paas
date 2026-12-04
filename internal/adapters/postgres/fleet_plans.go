package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

type FleetPlans struct{}

type fleetReview struct {
	expected           int64
	current            int64
	name, kind, impact string
	differences        []ports.PlanDifferenceRecord
	basis              []any
	blocked            error
	apply              func(context.Context, model.ChangePlan) error
}

type fleetPlanInput struct {
	Name, Reason                                              string
	Compromised                                               *bool
	BaseGeneration                                            int64
	ProviderAccountRef                                        work.ID
	ProjectRef, EnvironmentRef                                work.ID
	Namespace, GatewayName, GatewayNamespace, GatewayListener string
	Labels                                                    map[string]string
	Spec                                                      struct {
		Network struct {
			Provider       string
			PrivateAddress *netip.Addr
		}
		OpenTailnetAccepted bool
		Roles               []string
		Runtime             sqlgen.RuntimeKind
		Distribution        string
		EdgeServerRef       work.ID
		Region              *string
		TargetRefs          []struct {
			Kind string
			UID  work.ID
		}
	}
}

func fleetSubjectKind(action model.Action) string {
	switch action {
	case model.PlanProviderAccountRevoke:
		return "ProviderAccount"
	case model.PlanUserAccountDelete:
		return "User"
	case model.PlanAgentRevoke:
		return "Agent"
	case model.PlanClusterConnect, model.PlanClusterRemove:
		return "Cluster"
	case model.PlanPlacementGroupSet:
		return "PlacementGroup"
	case model.PlanServerAdd, model.PlanServerEdit, model.PlanServerRemove:
		return "Server"
	default:
		return ""
	}
}

func (store *Store) FleetPlanSubject(ctx context.Context, scope ports.TenantScope, action model.Action, name string) (work.ID, error) {
	var subject work.ID
	err := store.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		id, err := tx.(*tenantTx).fleetNamedSubject(ctx, action, name)
		subject = id.Bytes
		return lookupError(err)
	})
	if subject == (work.ID{}) {
		subject = fleetDerivedID(scope.Ref().OrganizationID, fleetSubjectKind(action)+"/"+name)
	}
	return subject, err
}

func (tx *tenantTx) fleetNamedSubject(ctx context.Context, action model.Action, name string) (pgtype.UUID, error) {
	switch action {
	case model.PlanClusterConnect:
		return tx.queries.ResolveFleetCluster(ctx, sqlgen.ResolveFleetClusterParams{OrgID: tx.org(), Name: name})
	case model.PlanPlacementGroupSet:
		return tx.queries.ResolveFleetGroup(ctx, sqlgen.ResolveFleetGroupParams{OrgID: tx.org(), Name: name})
	case model.PlanServerAdd, model.PlanServerEdit, model.PlanServerRemove:
		return tx.queries.ResolveFleetServer(ctx, sqlgen.ResolveFleetServerParams{OrgID: tx.org(), Name: name})
	case model.PlanAgentRevoke, model.PlanClusterRemove, model.PlanProviderAccountRevoke, model.PlanUserAccountDelete:
		return pgtype.UUID{}, errcode.REQ006
	default:
		return pgtype.UUID{}, errcode.REQ006
	}
}

func fleetDerivedID(namespace work.ID, name string) work.ID {
	digest := sha256.Sum256(append(namespace[:], []byte(name)...))
	id := work.ID(digest[:16])
	id[6] = (id[6] & 0x0f) | 0x80
	id[8] = (id[8] & 0x3f) | 0x80
	return id
}

func (FleetPlans) Evaluate(ctx context.Context, transaction ports.TenantTx, action model.Action, resource ports.ScopedResource,
	input json.RawMessage) (PlanEvaluation, error) {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store.role != API || !model.FleetPlan(action) ||
		tx.session.scope.Ref() != resource.Scope || tx.session.scope.Kind() != work.ScopeOrganization || resource.Resource.ID == (work.ID{}) {
		return PlanEvaluation{}, errcode.RES001
	}
	var body fleetPlanInput
	if err := json.Unmarshal(input, &body); err != nil || body.BaseGeneration < 0 ||
		(fleetPlanNeedsName(action) && !fleetName(body.Name)) {
		return PlanEvaluation{}, errcode.REQ006
	}
	if action == model.PlanAgentRevoke || model.FleetRemovalPlan(action) {
		if err := tx.lockFleetRemoval(ctx, resource.Scope); err != nil {
			return PlanEvaluation{}, err
		}
	}
	id := postgresID(resource.Resource.ID)
	review := fleetReview{expected: body.BaseGeneration, name: body.Name, kind: fleetSubjectKind(action), impact: "instant"}
	var err error
	switch action {
	case model.PlanProviderAccountRevoke, model.PlanUserAccountDelete:
		err = tx.reviewCheckpointRevocation(ctx, action, id, body, &review)
	case model.PlanAgentRevoke:
		err = tx.reviewAgentRevoke(ctx, id, body, &review)
	case model.PlanClusterRemove:
		err = tx.reviewClusterRemoval(ctx, id, &review)
	case model.PlanServerAdd, model.PlanServerEdit, model.PlanServerRemove:
		err = tx.reviewFleetServer(ctx, action, id, body, &review)
	case model.PlanClusterConnect:
		err = tx.reviewFleetCluster(ctx, id, body, &review)
	case model.PlanPlacementGroupSet:
		err = tx.reviewFleetGroup(ctx, id, body, &review)
	}
	if err != nil {
		return PlanEvaluation{}, err
	}
	if tx.applyingPlan && model.FleetRemovalPlan(action) && review.blocked != nil {
		return PlanEvaluation{}, review.check()
	}
	encoded, err := json.Marshal(struct {
		Differences []ports.PlanDifferenceRecord
		Basis       []any
	}{review.differences, review.basis})
	if err != nil {
		return PlanEvaluation{}, err
	}
	tx.fleetReview = &review
	resource.Resource.Generation = work.Generation(unsignedCounter(review.current))
	changes := []plans.ChangeUnit{{Target: resource.Resource.ID, Transition: action}}
	for _, difference := range review.differences {
		if action != model.PlanAgentRevoke && difference.Reference != (work.ID{}) {
			changes = append(changes, plans.ChangeUnit{Target: difference.Reference, Transition: model.Action(difference.Component)})
		}
	}
	rule, _ := policy.Lookup(action)
	return PlanEvaluation{SubjectName: review.name, Resource: resource, Risk: rule.Risk, Irreversible: action == model.PlanServerRemove || action == model.PlanAgentRevoke || model.CheckpointRevocationPlan(action),
		Changes: changes, DiffDigest: sha256.Sum256(encoded)}, nil
}

func (tx *tenantTx) lockFleetRemoval(ctx context.Context, scope model.ScopeRef) error {
	if err := tx.queries.ShareTrustLock(ctx, postgresID(scope.InstallationID)); err != nil {
		return databaseError("could not lock fleet removal trust", err)
	}
	return lockNodeRevocation(ctx, tx.raw, scope.OrganizationID, true)
}

func fleetPlanNeedsName(action model.Action) bool {
	switch action {
	case model.PlanServerAdd, model.PlanServerEdit, model.PlanClusterConnect, model.PlanPlacementGroupSet:
		return true
	case model.PlanAgentRevoke, model.PlanServerRemove, model.PlanClusterRemove, model.PlanProviderAccountRevoke, model.PlanUserAccountDelete:
		return false
	default:
		return true
	}
}

func (FleetPlans) Apply(ctx context.Context, transaction ports.TenantTx, plan model.ChangePlan) error {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.fleetReview == nil || tx.fleetReview.apply == nil {
		return errcode.PLATFORM001
	}
	review := tx.fleetReview
	if err := review.check(); err != nil {
		return err
	}
	return fleetWriteError(review.apply(ctx, plan))
}

func (r fleetReview) checkReview(action model.Action) error {
	if model.FleetRemovalPlan(action) && r.expected == r.current {
		return nil
	}
	return r.check()
}

func (r fleetReview) check() error {
	if r.expected != r.current {
		return errcode.PLAN003
	}
	return r.blocked
}

func fleetWriteError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "23505" || pgErr.Code == "23503") {
		return errcode.RES002
	}
	return databaseError("could not apply fleet plan", err)
}

func (tx *tenantTx) reviewFleetServer(ctx context.Context, action model.Action, id pgtype.UUID, body fleetPlanInput, review *fleetReview) error {
	row, err := tx.queries.FleetServerReview(ctx, sqlgen.FleetServerReviewParams{OrgID: tx.org(), ID: id})
	if err != nil && (!errors.Is(err, pgx.ErrNoRows) || action != model.PlanServerAdd) {
		return requiredLookupError(err)
	}
	review.current = row.Generation
	if action == model.PlanServerRemove {
		tx.reviewFleetRemoval(id, row, review)
		return nil
	}
	if err := tx.validateFleetServer(ctx, body, review); err != nil {
		return err
	}
	named, err := tx.fleetNamedSubject(ctx, action, body.Name)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return databaseError("could not check server name", err)
	}
	if named.Valid && named != id || row.DecommissionedAt.Valid || (action == model.PlanServerAdd && row.ID.Valid) {
		review.blocked = errcode.RES002
	}
	labels := body.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	data, err := json.Marshal(labels)
	if err != nil {
		return err
	}
	change := "replace"
	if action == model.PlanServerAdd {
		change = "add"
	}
	review.differences = []ports.PlanDifferenceRecord{{Component: "server", Change: change, Reference: id.Bytes}}
	review.serverChanges(row, body, data)
	review.apply = func(ctx context.Context, _ model.ChangePlan) error {
		return tx.applyFleetServer(ctx, action, id, body, data)
	}
	return nil
}

func (review *fleetReview) serverChanges(row sqlgen.FleetServerReviewRow, body fleetPlanInput, labels []byte) {
	review.field("name", row.Name, body.Name)
	review.field("roles", strings.Join(row.Roles, ","), strings.Join(body.Spec.Roles, ","))
	review.field("network/provider", row.NetworkProvider, body.Spec.Network.Provider)
	review.field("network/privateAddress", fleetAddress(row.PrivateAddress), fleetAddress(body.Spec.Network.PrivateAddress))
	review.field("providerAccountRef", fleetUUID(row.ProviderAccountID.Bytes), fleetUUID(body.ProviderAccountRef))
	review.field("openTailnetAccepted", strconv.FormatBool(row.OpenTailnetAccepted), strconv.FormatBool(body.Spec.OpenTailnetAccepted))
	var oldLabels map[string]string
	if json.Unmarshal(row.Labels, &oldLabels) != nil {
		oldLabels = map[string]string{}
	}
	old, _ := json.Marshal(oldLabels)
	review.field("labels", string(old), string(labels))
}

func (review *fleetReview) field(path, before, after string) {
	if before == after {
		return
	}
	change := "replace"
	switch {
	case before == "":
		change = "add"
	case after == "":
		change = "remove"
	}
	review.differences = append(review.differences, ports.PlanDifferenceRecord{Component: path, Change: change, Before: before, After: after})
}

func fleetAddress(address *netip.Addr) string {
	if address == nil {
		return ""
	}
	return address.String()
}

func fleetUUID(id work.ID) string {
	if id == (work.ID{}) {
		return ""
	}
	return id.String()
}

func (tx *tenantTx) validateFleetServer(ctx context.Context, body fleetPlanInput, review *fleetReview) error {
	network, roles := body.Spec.Network, body.Spec.Roles
	if len(roles) == 0 || len(roles) > 4 ||
		(network.PrivateAddress != nil && !validate.PrivateBackendIP(*network.PrivateAddress)) ||
		(network.Provider != "tailscale" && network.Provider != "byo") ||
		(network.Provider == "byo" && (body.ProviderAccountRef != (work.ID{}) || body.Spec.OpenTailnetAccepted)) {
		return errcode.REQ006
	}
	for i, role := range roles {
		switch role {
		case "workload", "builder", "edge", "cluster-connector":
		default:
			return errcode.REQ006
		}
		if slices.Contains(roles[:i], role) {
			return errcode.REQ006
		}
	}
	if body.ProviderAccountRef != (work.ID{}) {
		gen, err := tx.queries.FleetTailnetProvider(ctx, sqlgen.FleetTailnetProviderParams{OrgID: tx.org(), ID: postgresID(body.ProviderAccountRef)})
		if err != nil {
			return requiredLookupError(err)
		}
		review.basis = append(review.basis, gen)
	}
	return nil
}

func (tx *tenantTx) applyFleetServer(ctx context.Context, action model.Action, id pgtype.UUID, body fleetPlanInput, labels []byte) error {
	roles, network := body.Spec.Roles, body.Spec.Network
	if action == model.PlanServerAdd {
		err := tx.queries.InsertFleetServer(ctx, sqlgen.InsertFleetServerParams{OrgID: tx.org(), ID: id, Name: body.Name, Roles: roles,
			NetworkProvider: network.Provider, PrivateAddress: network.PrivateAddress, Labels: labels,
			ProviderAccountID: postgresID(body.ProviderAccountRef), OpenTailnetAccepted: body.Spec.OpenTailnetAccepted})
		if err != nil {
			return err
		}
		return tx.queries.InsertFleetServerTarget(ctx, sqlgen.InsertFleetServerTargetParams{
			OrgID: tx.org(), ID: postgresID(fleetDerivedID(id.Bytes, "target")), ServerID: id,
		})
	}
	count, err := tx.queries.UpdateFleetServer(ctx, sqlgen.UpdateFleetServerParams{OrgID: tx.org(), ID: id, Name: body.Name, Roles: roles,
		NetworkProvider: network.Provider, PrivateAddress: network.PrivateAddress, Labels: labels,
		ProviderAccountID: postgresID(body.ProviderAccountRef), OpenTailnetAccepted: body.Spec.OpenTailnetAccepted})
	if err := affected("could not update server inventory", count, err); err != nil {
		return err
	}
	return tx.queries.TouchFleetServerTarget(ctx, sqlgen.TouchFleetServerTargetParams{OrgID: tx.org(), ServerID: id})
}

func (tx *tenantTx) reviewFleetRemoval(id pgtype.UUID, row sqlgen.FleetServerReviewRow, review *fleetReview) {
	review.name, review.impact = row.Name, "disruptive"
	review.differences = []ports.PlanDifferenceRecord{{Component: "server", Reference: id.Bytes, Change: "replace"}}
	for _, entry := range []struct {
		component string
		ids       []pgtype.UUID
	}{{"assignments", row.Assignments}, {"retained-volumes", row.Claims}, {"edge-routes", row.Routes}, {"live-agent", row.LiveAgents}, {"open-enrollment", row.LiveEnrollments}} {
		for _, value := range entry.ids {
			review.differences = append(review.differences, ports.PlanDifferenceRecord{Component: entry.component, Reference: value.Bytes, Change: "replace"})
		}
	}
	review.basis = []any{row.DecommissionedAt.Valid}
	if row.DecommissionedAt.Valid || len(row.Assignments) != 0 || len(row.Routes) != 0 || len(row.LiveAgents) != 0 || len(row.LiveEnrollments) != 0 {
		review.blocked = errcode.RES002
	}
	review.apply = func(ctx context.Context, _ model.ChangePlan) error {
		count, err := tx.queries.DecommissionFleetServer(ctx, sqlgen.DecommissionFleetServerParams{OrgID: tx.org(), ID: id})
		if err := affected("could not decommission server", count, err); err != nil {
			return err
		}
		return tx.queries.TouchFleetServerTarget(ctx, sqlgen.TouchFleetServerTargetParams{OrgID: tx.org(), ServerID: id})
	}
}

func fleetName(value string) bool {
	name, err := validate.DNSName(value)
	return err == nil && name == value && !strings.Contains(name, ".")
}

func (tx *tenantTx) reviewFleetCluster(ctx context.Context, id pgtype.UUID, body fleetPlanInput, review *fleetReview) error {
	if body.Spec.Runtime != sqlgen.RuntimeKindKubernetes || (body.Spec.Distribution != "k3s" && body.Spec.Distribution != "kubernetes") ||
		!fleetName(body.Namespace) || !fleetName(body.GatewayNamespace) || !fleetName(body.GatewayName) || !fleetName(body.GatewayListener) ||
		body.ProjectRef == (work.ID{}) || body.EnvironmentRef == (work.ID{}) {
		return errcode.REQ006
	}
	environment, err := tx.queries.ReadPlanEnvironment(ctx, sqlgen.ReadPlanEnvironmentParams{
		OrgID: tx.org(), ProjectID: postgresID(body.ProjectRef), ID: postgresID(body.EnvironmentRef),
	})
	if err != nil {
		return requiredLookupError(err)
	}
	review.basis = append(review.basis, environment.Generation, environment.PolicyGeneration)
	row, err := tx.queries.FleetClusterReview(ctx, sqlgen.FleetClusterReviewParams{OrgID: tx.org(), ID: id})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return databaseError("could not review cluster", err)
	}
	review.current = row.Generation
	named, err := tx.fleetNamedSubject(ctx, model.PlanClusterConnect, body.Name)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return databaseError("could not check cluster name", err)
	}
	conflict, err := tx.queries.FleetClusterBindingConflict(ctx, sqlgen.FleetClusterBindingConflictParams{
		OrgID: tx.org(), ClusterID: id, EnvironmentID: postgresID(body.EnvironmentRef), Namespace: body.Namespace,
	})
	if err != nil {
		return databaseError("could not check cluster namespace", err)
	}
	if conflict || row.DecommissionedAt.Valid || named.Valid && named != id || row.Generation != 0 && row.Distribution != body.Spec.Distribution {
		review.blocked = errcode.RES002
	}
	review.differences = []ports.PlanDifferenceRecord{{Component: "cluster-bindings", Reference: body.EnvironmentRef, Change: "add"}}
	review.field("namespace", "", body.Namespace)
	review.field("gateway/name", "", body.GatewayName)
	review.field("gateway/namespace", "", body.GatewayNamespace)
	review.field("gateway/listener", "", body.GatewayListener)
	review.apply = func(ctx context.Context, _ model.ChangePlan) error {
		if err := tx.applyFleetCluster(ctx, id, body, row.Generation); err != nil {
			return err
		}
		return tx.queries.InsertFleetClusterBinding(ctx, sqlgen.InsertFleetClusterBindingParams{
			OrgID: tx.org(), ClusterID: id, ProjectID: postgresID(body.ProjectRef), EnvironmentID: postgresID(body.EnvironmentRef),
			Namespace: body.Namespace, GatewayNamespace: body.GatewayNamespace, GatewayName: body.GatewayName, GatewayListener: body.GatewayListener,
		})
	}
	return nil
}

func (tx *tenantTx) applyFleetCluster(ctx context.Context, id pgtype.UUID, body fleetPlanInput, generation int64) error {
	if generation != 0 {
		count, err := tx.queries.TouchFleetCluster(ctx, sqlgen.TouchFleetClusterParams{OrgID: tx.org(), ID: id})
		return affected("could not advance cluster generation", count, err)
	}
	if err := tx.queries.InsertFleetCluster(ctx, sqlgen.InsertFleetClusterParams{
		OrgID: tx.org(), ID: id, Name: body.Name, Distribution: body.Spec.Distribution,
	}); err != nil {
		return err
	}
	if err := tx.queries.InsertFleetClusterTarget(ctx, sqlgen.InsertFleetClusterTargetParams{
		OrgID: tx.org(), ID: postgresID(fleetDerivedID(id.Bytes, "target")), ClusterID: id,
	}); err != nil {
		return err
	}
	if err := tx.queries.BindTenantInstallation(ctx, tx.org()); err != nil {
		return err
	}
	return tx.queries.ScheduleDispatchOrg(ctx, tx.org())
}

func (tx *tenantTx) reviewFleetGroup(ctx context.Context, id pgtype.UUID, body fleetPlanInput, review *fleetReview) error {
	runtime := body.Spec.Runtime
	if (runtime != sqlgen.RuntimeKindDocker && runtime != sqlgen.RuntimeKindKubernetes) ||
		(body.Spec.EdgeServerRef != (work.ID{}) && runtime != sqlgen.RuntimeKindDocker) ||
		(body.Spec.Region != nil && !fleetName(*body.Spec.Region)) || len(body.Spec.TargetRefs) > 100 {
		return errcode.REQ006
	}
	rows, err := tx.queries.ReadFleetGroups(ctx, sqlgen.ReadFleetGroupsParams{OrgID: tx.org(), ID: id, PageLimit: 1})
	if err != nil {
		return databaseError("could not review placement group", err)
	}
	var previous sqlgen.ReadFleetGroupsRow
	if len(rows) == 1 {
		previous = rows[0]
	}
	review.current = previous.Generation
	if previous.Generation != 0 && previous.Runtime != runtime {
		review.blocked = errcode.RES002
	}
	old := make(map[work.ID]bool, len(previous.Members))
	for _, value := range previous.Members {
		old[value.Bytes] = true
	}
	named, err := tx.fleetNamedSubject(ctx, model.PlanPlacementGroupSet, body.Name)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return databaseError("could not check placement group name", err)
	}
	if named.Valid && named != id {
		review.blocked = errcode.RES002
	}
	if err := tx.reviewFleetEdge(ctx, body.Spec.EdgeServerRef, review); err != nil {
		return err
	}
	targets, err := tx.reviewFleetMembers(ctx, id, body, old, review)
	if err != nil {
		return err
	}
	var region string
	if body.Spec.Region != nil {
		region = *body.Spec.Region
	}
	review.field("runtime", string(previous.Runtime), string(runtime))
	review.field("region", previous.Region, region)
	review.field("edgeServerRef", fleetUUID(previous.EdgeServerID.Bytes), fleetUUID(body.Spec.EdgeServerRef))
	review.apply = func(ctx context.Context, _ model.ChangePlan) error {
		return tx.applyFleetGroup(ctx, id, body, targets, review.current)
	}
	return nil
}

func (tx *tenantTx) reviewFleetEdge(ctx context.Context, edge work.ID, review *fleetReview) error {
	if edge == (work.ID{}) {
		return nil
	}
	row, err := tx.queries.FleetServerReview(ctx, sqlgen.FleetServerReviewParams{OrgID: tx.org(), ID: postgresID(edge)})
	if err != nil {
		return requiredLookupError(err)
	}
	if row.DecommissionedAt.Valid || !slices.Contains(row.Roles, "edge") {
		review.blocked = errcode.RUN002
	}
	review.basis = append(review.basis, row.Generation)
	return nil
}

func (tx *tenantTx) reviewFleetMembers(ctx context.Context, id pgtype.UUID, body fleetPlanInput,
	old map[work.ID]bool, review *fleetReview) ([]pgtype.UUID, error) {
	runtime := body.Spec.Runtime
	kind := "Server"
	if runtime == sqlgen.RuntimeKindKubernetes {
		kind = "Cluster"
	}
	seen := make(map[work.ID]bool, len(body.Spec.TargetRefs))
	ids := make([]pgtype.UUID, 0, len(body.Spec.TargetRefs))
	review.differences = []ports.PlanDifferenceRecord{{Component: "placement-group", Reference: id.Bytes, Change: "replace"}}
	if review.current == 0 {
		review.differences[0].Change = "add"
	}
	for _, member := range body.Spec.TargetRefs {
		if member.Kind != kind || member.UID == (work.ID{}) || seen[member.UID] {
			return nil, errcode.REQ006
		}
		seen[member.UID] = true
		target, err := tx.queries.FleetGroupMember(ctx, sqlgen.FleetGroupMemberParams{
			OrgID: tx.org(), Runtime: runtime, SubjectID: postgresID(member.UID),
		})
		if err != nil {
			return nil, requiredLookupError(err)
		}
		ids = append(ids, target.ID)
		review.basis = append(review.basis, target)
		if !old[member.UID] {
			review.differences = append(review.differences, ports.PlanDifferenceRecord{Component: "members", Reference: member.UID, Change: "add"})
		}
	}
	for member := range old {
		if !seen[member] {
			review.differences = append(review.differences, ports.PlanDifferenceRecord{Component: "members", Reference: member, Change: "remove"})
		}
	}
	slices.SortFunc(review.differences[1:], func(a, b ports.PlanDifferenceRecord) int {
		return slices.Compare(a.Reference[:], b.Reference[:])
	})
	assignments, err := tx.queries.FleetGroupAssignments(ctx, sqlgen.FleetGroupAssignmentsParams{OrgID: tx.org(), GroupID: id})
	if err != nil {
		return nil, databaseError("could not review active placements", err)
	}
	for _, assignment := range assignments {
		if !slices.Contains(ids, assignment.TargetID) {
			review.blocked = errcode.RES002
		}
	}
	review.basis = append(review.basis, assignments)
	return ids, nil
}

func (tx *tenantTx) applyFleetGroup(ctx context.Context, id pgtype.UUID, body fleetPlanInput, members []pgtype.UUID, generation int64) error {
	runtime, edge := body.Spec.Runtime, postgresID(body.Spec.EdgeServerRef)
	var region any
	if body.Spec.Region != nil {
		region = *body.Spec.Region
	}
	if generation == 0 {
		if err := tx.queries.InsertFleetGroup(ctx, sqlgen.InsertFleetGroupParams{
			OrgID: tx.org(), ID: id, Name: body.Name, Runtime: runtime, Region: region, EdgeServerID: edge,
		}); err != nil {
			return err
		}
	} else {
		count, err := tx.queries.UpdateFleetGroup(ctx, sqlgen.UpdateFleetGroupParams{
			OrgID: tx.org(), ID: id, Runtime: runtime, Region: region, EdgeServerID: edge,
		})
		if err := affected("could not update placement group", count, err); err != nil {
			return err
		}
	}
	if err := tx.queries.DeleteFleetGroupMembers(ctx, sqlgen.DeleteFleetGroupMembersParams{
		OrgID: tx.org(), GroupID: id, Keep: members,
	}); err != nil {
		return err
	}
	for _, member := range members {
		if err := tx.queries.AddFleetGroupMember(ctx, sqlgen.AddFleetGroupMemberParams{
			OrgID: tx.org(), GroupID: id, TargetID: member, Runtime: runtime,
		}); err != nil {
			return err
		}
	}
	return nil
}
