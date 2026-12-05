package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net/netip"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type routeExecutionInput struct {
	Generation     work.Generation `json:"generation"`
	CanonicalInput []byte          `json:"canonicalInput"`
}

func (s EdgeConfiguration) PrepareRouteInput(ctx context.Context, tx ports.TenantTx, action model.Action, target work.ID,
	request any) (any, error) {
	db, ok := tx.(*tenantTx)
	if !ok || db.store.role != API || db.session.scope.Kind() != work.ScopeEnvironment {
		return nil, errcode.RES001
	}
	data, err := json.Marshal(request)
	if err != nil {
		return nil, errcode.REQ006
	}
	var input routeChangeInput
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &input) != nil || json.Unmarshal(data, &fields) != nil || fields == nil {
		return nil, errcode.REQ006
	}
	state, err := loadRoutePlanState(ctx, db, action, target, input)
	if err != nil {
		return nil, err
	}
	execution, err := s.manualRouteExecution(ctx, db, action, target, input, state)
	if err != nil || execution == nil {
		return fields, err
	}
	fields["routeExecution"], err = json.Marshal(execution)
	return fields, err
}

func simpleManualRoute(input routeChangeInput, row sqlgen.RoutePlanSubjectRow) bool {
	spec := input.Spec
	return spec.Exposure.Mode == "edge" && spec.DNS.Mode == "manual" && len(spec.Routing.GroupRefs) == 1 &&
		(row.Generation == 0 || (row.ExposureMode == "edge" && row.DnsMode == "manual" &&
			row.SelectedGroupID.Bytes == spec.Routing.GroupRefs[0] && row.RoutingMode == spec.Routing.Mode))
}

func (s EdgeConfiguration) manualRouteExecution(ctx context.Context, db *tenantTx, action model.Action, target work.ID,
	input routeChangeInput, state routePlanState) (*routeExecutionInput, error) {
	row := state.subject
	kubernetes, err := routeOnKubernetes(ctx, db, action, input, row)
	if err != nil {
		return nil, err
	}
	if kubernetes {
		return s.kubernetesRouteExecution(ctx, db, action, target, input, state)
	}
	if s.RouteWork == nil {
		return nil, nil
	}
	binding := runtime.RouteWorkInput{Route: target, Host: row.Host, Group: row.SelectedGroupID.Bytes, Profile: "edge"}
	if action == "planRouteDelete" {
		if row.ExposureMode != "edge" || row.DnsMode != "manual" {
			return nil, nil
		}
		binding.Remove = true
	} else {
		if !simpleManualRoute(input, row) {
			return nil, nil
		}
		binding.Host, binding.Group = input.Spec.Host, input.Spec.Routing.GroupRefs[0]
		backends, err := routeExecutionBackends(ctx, db, input, state)
		if err != nil || len(backends) == 0 {
			return nil, err
		}
		binding.Backends = backends
	}
	if row.Generation < 0 || row.Generation >= math.MaxInt64/8 {
		return nil, errcode.ROUTE002
	}
	payload, err := s.RouteWork(binding)
	if err != nil {
		return nil, err
	}
	return &routeExecutionInput{Generation: work.Generation(unsignedCounter(row.Generation + 1)), CanonicalInput: payload}, nil
}

func routeExecutionBackends(ctx context.Context, db *tenantTx, input routeChangeInput, state routePlanState) ([]runtime.RouteWorkBackend, error) {
	rows, err := db.queries.ReadRouteExecutionBackends(ctx, sqlgen.ReadRouteExecutionBackendsParams{
		OrgID: db.org(), GroupID: postgresID(input.Spec.Routing.GroupRefs[0]), ServiceID: state.service, PortName: input.Spec.Port,
	})
	if err != nil {
		return nil, databaseError("could not read approved private route backends", err)
	}
	if len(rows) > 32 {
		return nil, errcode.ROUTE002
	}
	backends := make([]runtime.RouteWorkBackend, 0, len(rows))
	for _, row := range rows {
		addr, err := netip.ParseAddr(row.Address)
		if err != nil || !validate.PrivateBackendIP(addr) || row.Port < 1 || row.Port > 65535 {
			return nil, errcode.ROUTE002
		}
		backends = append(backends, runtime.RouteWorkBackend{
			Server: row.ID.Bytes, Address: netip.AddrPortFrom(addr, uint16(row.Port)),
		})
	}
	return backends, nil
}

func validRouteExecution(raw json.RawMessage, expected *routeExecutionInput) bool {
	var approved struct {
		Execution *routeExecutionInput `json:"routeExecution"`
	}
	if json.Unmarshal(raw, &approved) != nil {
		return false
	}
	if expected == nil || approved.Execution == nil {
		return expected == approved.Execution
	}
	return expected.Generation == approved.Execution.Generation && bytes.Equal(expected.CanonicalInput, approved.Execution.CanonicalInput)
}
