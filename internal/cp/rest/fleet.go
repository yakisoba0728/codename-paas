package rest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type Fleet struct {
	Reader       ports.FleetReader
	Enrollment   ports.EnrollmentApprover
	Quarantine   ports.AgentQuarantineReleaser
	Subjects     ports.FleetPlanSubjects
	Placement    ports.FleetPlacementReader
	Authorizer   ports.Authorizer
	Generation   func(context.Context, ports.TenantScope) (work.Generation, error)
	Installation work.ID
	CursorKey    work.Digest
	Now          func() time.Time
}

func (f *Fleet) scope(ctx context.Context, org, project, environment server.UID) (ports.TenantScope, error) {
	return tenantScope(Principal(ctx), model.ScopeRef{InstallationID: f.Installation, OrganizationID: work.ID(org),
		ProjectID: work.ID(project), EnvironmentID: work.ID(environment)})
}

func (f *Fleet) authorizeRead(ctx context.Context, action model.Action, scope ports.TenantScope, id work.ID) error {
	generation, err := f.Generation(ctx, scope)
	if err != nil {
		return err
	}
	decision, err := f.Authorizer.Decide(ctx, scope.Subject(), action, ports.ScopedResource{
		Scope: scope.Ref(), Resource: work.ResourceRef{ID: id},
	}, ports.PolicySnapshot{Generation: generation, Risk: model.RiskRead})
	if err == nil && !decision.Allowed {
		return errcode.Code(decision.Code)
	}
	return err
}

type fleetRead struct {
	org, project, environment server.UID
	id                        work.ID
	size                      *int
	token                     *string
	group, target             *server.UID
	runtime                   *server.Runtime
	role                      *server.Role
}

func fleetQuery(ctx context.Context, f *Fleet, action model.Action, input fleetRead) (ports.FleetQuery, error) {
	scope, err := f.scope(ctx, input.org, input.project, input.environment)
	if err != nil {
		return ports.FleetQuery{}, err
	}
	if err := f.authorizeRead(ctx, action, scope, input.id); err != nil {
		return ports.FleetQuery{}, err
	}
	query := ports.FleetQuery{Scope: scope, ID: input.id, Group: uidValue(input.group), Target: uidValue(input.target), Limit: 1}
	if input.runtime != nil {
		query.Runtime = string(*input.runtime)
	}
	if input.role != nil {
		query.Role = string(*input.role)
	}
	if input.id != (work.ID{}) {
		return query, nil
	}
	query.Limit = 51
	if input.size != nil {
		if *input.size < 1 || *input.size > 100 {
			return query, errcode.REQ001
		}
		query.Limit = int32(*input.size) + 1
	}
	if input.token != nil {
		query.After, err = f.decodeCursor(action, query, *input.token)
	}
	return query, err
}

func (f *Fleet) cursorMAC(action model.Action, query ports.FleetQuery, data []byte) []byte {
	mac := hmac.New(sha256.New, f.CursorKey[:])
	_, _ = mac.Write([]byte("codename/fleet/v1/" + action))
	ref := query.Scope.Ref()
	for _, id := range []work.ID{ref.InstallationID, ref.OrganizationID, ref.ProjectID, ref.EnvironmentID,
		work.ID(query.Scope.Subject().ID()), query.Group, query.Target} {
		_, _ = mac.Write(id[:])
	}
	_, _ = mac.Write([]byte{byte(query.Scope.Subject().Kind())})
	_, _ = mac.Write([]byte(query.Runtime + "\x00" + query.Role))
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

const fleetCursorPayload = 8 + len(work.ID{})

func (f *Fleet) encodeCursor(action model.Action, query ports.FleetQuery, last work.ID) string {
	data, _ := binary.Append(nil, binary.BigEndian, f.Now().Unix())
	data = append(data, last[:]...)
	data = append(data, f.cursorMAC(action, query, data)...)
	return base64.RawURLEncoding.EncodeToString(data)
}

func (f *Fleet) decodeCursor(action model.Action, query ports.FleetQuery, token string) (work.ID, error) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(data) != fleetCursorPayload+sha256.Size ||
		!hmac.Equal(data[fleetCursorPayload:], f.cursorMAC(action, query, data[:fleetCursorPayload])) {
		return work.ID{}, errcode.REQ002
	}
	var issued int64
	if _, err := binary.Decode(data[:8], binary.BigEndian, &issued); err != nil {
		return work.ID{}, errcode.REQ002
	}
	age := f.Now().Sub(time.Unix(issued, 0))
	if age < 0 || age >= 15*time.Minute {
		return work.ID{}, errcode.REQ002
	}
	return work.ID(data[8:fleetCursorPayload]), nil
}

func fleetGet[R any, T any](ctx context.Context, f *Fleet, action model.Action, input fleetRead,
	read func(context.Context, ports.FleetQuery) ([]R, error), view func(ports.TenantScope, R) T,
	version func(*T) *string) (T, *string, error) {
	var zero T
	if input.id == (work.ID{}) {
		return zero, nil, errcode.REQ001
	}
	query, err := fleetQuery(ctx, f, action, input)
	if err != nil {
		return zero, nil, err
	}
	rows, err := read(ctx, query)
	if err != nil {
		return zero, nil, err
	}
	if len(rows) != 1 {
		return zero, nil, errcode.RES001
	}
	result := view(query.Scope, rows[0])
	value, err := fleetVersion(&result, version)
	return result, new(strconv.Quote(value)), err
}

func fleetVersion[T any](value *T, version func(*T) *string) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	digest := "sha256:" + work.Digest(sha256.Sum256(raw)).String()
	if version != nil {
		*version(value) = digest
	}
	return digest, nil
}

func fleetList[R interface{ FleetID() work.ID }, T any](ctx context.Context, f *Fleet, action model.Action, input fleetRead,
	read func(context.Context, ports.FleetQuery) ([]R, error), view func(ports.TenantScope, R) T,
	version func(*T) *string) ([]T, *string, error) {
	query, err := fleetQuery(ctx, f, action, input)
	if err != nil {
		return nil, nil, err
	}
	rows, err := read(ctx, query)
	if err != nil {
		return nil, nil, err
	}
	var next *string
	if len(rows) == int(query.Limit) {
		rows = rows[:len(rows)-1]
		next = new(f.encodeCursor(action, query, rows[len(rows)-1].FleetID()))
	}
	items := make([]T, 0, len(rows))
	for _, row := range rows {
		item := view(query.Scope, row)
		if version != nil {
			if _, err := fleetVersion(&item, version); err != nil {
				return nil, nil, err
			}
		}
		items = append(items, item)
	}
	return items, next, nil
}

func fleetPolicy(action, policy string) bool {
	switch model.Action(action) {
	case model.PlanServerAdd, model.PlanServerEdit, model.PlanServerRemove, model.PlanClusterConnect, model.PlanClusterRemove:
		return policy == "servers:write"
	case model.PlanPlacementGroupSet:
		return policy == "placements:write"
	case "listServer", "getServer", "listCluster", "getCluster", "verifyCluster", "listAgent", "getAgent",
		"listTarget", "getTarget", "explainPlacement", "listPlacementGroup", "getPlacementGroup", "listAssignment", "getAssignment":
		return policy == "inventory:read"
	case "approveEnrollment", "releaseAgentQuarantine":
		return policy == "human-fresh-mfa"
	case "listEnrollment", "getEnrollment", model.PlanAgentRevoke, model.PlanProviderAccountRevoke, model.PlanUserAccountDelete:
		return policy == "human-mfa"
	default:
		return false
	}
}
