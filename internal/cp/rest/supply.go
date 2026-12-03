package rest

import (
	"context"
	"encoding/binary"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/cp/rest/pagination"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type SupplyDependencies struct {
	Reader          ports.SupplyReader
	Installation    work.ID
	CursorKey       work.Digest
	InspectArtifact func(context.Context, ports.TenantTx, work.ID, work.ID, work.Digest, int64) ([]string, work.Generation, error)
	StageSecret     func(context.Context, ports.TenantTx, ports.PlanRef, ports.WriteOnlyValue) error
}

func (s *strictServer) supplyScope(ctx context.Context, org, project, env server.UID) (ports.TenantScope, error) {
	if org == (server.UID{}) {
		return ports.TenantScope{}, errcode.REQ006
	}
	return tenantScope(Principal(ctx), model.ScopeRef{
		InstallationID: s.deps.Supply.Installation, OrganizationID: work.ID(org),
		ProjectID: work.ID(project), EnvironmentID: work.ID(env),
	})
}

func (s *strictServer) secretScope(ctx context.Context, org, id server.UID) (ports.TenantScope, error) {
	scope, err := s.supplyScope(ctx, org, server.UID{}, server.UID{})
	if err != nil {
		return scope, err
	}
	return s.deps.Supply.Reader.SecretScope(ctx, scope, work.ID(id))
}

func (s *strictServer) resolveSecretScope(ctx context.Context, org server.UID, project, environment *server.UID) (ports.TenantScope, error) {
	if (project != nil && *project == (server.UID{})) || (environment != nil && *environment == (server.UID{})) {
		return ports.TenantScope{}, errcode.REQ006
	}
	if environment != nil && project == nil {
		id, err := s.deps.Supply.Reader.EnvironmentProject(ctx, work.ID(org), work.ID(*environment), Principal(ctx))
		if err != nil {
			return ports.TenantScope{}, err
		}
		project = new(server.UID(id))
	}
	return s.supplyScope(ctx, org, server.UID(uidValue(project)), server.UID(uidValue(environment)))
}

func supplyOrgGet[T any](ctx context.Context, s *strictServer, org, id server.UID, action model.Action,
	read func(context.Context, ports.SupplyQuery) ([]T, error),
) (T, error) {
	scope, err := s.supplyScope(ctx, org, server.UID{}, server.UID{})
	if err != nil {
		var zero T
		return zero, err
	}
	return supplyGet(ctx, scope, id, action, read)
}

func supplyOrgList[T, V any](ctx context.Context, s *strictServer, org server.UID, action model.Action, size *int, token *string,
	read func(context.Context, ports.SupplyQuery) ([]T, error), view func(T) (work.ID, V),
) ([]V, *string, error) {
	scope, err := s.supplyScope(ctx, org, server.UID{}, server.UID{})
	if err != nil {
		return nil, nil, err
	}
	return supplyList(ctx, s.deps.Supply.CursorKey, ports.SupplyQuery{Scope: scope, Action: action}, size, token, read, view)
}

func supplyGet[T any](ctx context.Context, scope ports.TenantScope, id server.UID, action model.Action,
	read func(context.Context, ports.SupplyQuery) ([]T, error),
) (T, error) {
	var zero T
	if id == (server.UID{}) {
		return zero, errcode.RES001
	}
	rows, err := read(ctx, ports.SupplyQuery{Scope: scope, Action: action, ID: work.ID(id), Limit: 1})
	if err != nil {
		return zero, err
	}
	if len(rows) != 1 {
		return zero, errcode.RES001
	}
	return rows[0], nil
}

func supplyList[T, V any](ctx context.Context, key work.Digest, query ports.SupplyQuery, size *int, token *string,
	read func(context.Context, ports.SupplyQuery) ([]T, error), view func(T) (work.ID, V),
) ([]V, *string, error) {
	limit := 50
	if size != nil {
		limit = *size
	}
	if limit < 1 || limit > 100 {
		return nil, nil, errcode.REQ001
	}
	query.Limit = int32(limit + 1)
	now := time.Now()
	expires := now.Add(15 * time.Minute).Unix()
	binding := pagination.Binding{Key: key, Domain: "codename/supply-page/v1/" + string(query.Action), Scope: query.Scope, Filter: query.Application}
	const positionSize = 8 + len(work.ID{})
	if token != nil {
		data, ok := binding.Decode(*token, positionSize)
		if !ok {
			return nil, nil, errcode.REQ002
		}
		if _, err := binary.Decode(data[:8], binary.BigEndian, &expires); err != nil || expires <= now.Unix() {
			return nil, nil, errcode.REQ002
		}
		query.After = work.ID(data[8:])
	}
	rows, err := read(ctx, query)
	if err != nil {
		return nil, nil, err
	}
	items := make([]V, 0, min(limit, len(rows)))
	var last work.ID
	for _, row := range rows[:min(limit, len(rows))] {
		id, value := view(row)
		items = append(items, value)
		last = id
	}
	if len(rows) <= limit {
		return items, nil, nil
	}
	data, _ := binary.Append(nil, binary.BigEndian, expires)
	data = append(data, last[:]...)
	return items, binding.Encode(data), nil
}

func supplyETag(meta ports.SupplyMetadata) *string {
	return new(strconv.Quote(strconv.FormatUint(uint64(meta.Generation), 10)))
}

func supplyID(id work.ID) *server.UID {
	if id == (work.ID{}) {
		return nil
	}
	return new(server.UID(id))
}

func isSupplyOperation(action string) bool {
	if ports.IsSupplyPlan(model.Action(action)) {
		return true
	}
	switch action {
	case "getBuildPool", "listBuildPool", "getArtifact", "listArtifact", "getRegistry", "listRegistry",
		"getSource", "listSource", "getSecret", "listSecrets":
		return true
	default:
		return false
	}
}

func missingSupply(action string, deps Dependencies) bool {
	return isSupplyOperation(action) && (deps.Supply == nil || deps.Supply.Reader == nil ||
		(ports.IsSupplyPlan(model.Action(action)) && deps.PlanOperations == nil) ||
		(action == string(ports.PlanArtifactSubmit) && deps.Supply.InspectArtifact == nil))
}

func supplyPolicy(action, permission string) bool {
	rule, ok := policy.Lookup(model.Action(action))
	return isSupplyOperation(action) && ok && rule.Permission == permission
}
