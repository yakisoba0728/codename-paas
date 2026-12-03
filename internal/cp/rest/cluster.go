package rest

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// ClusterResolver resolves an authorized organization and cluster to its enrolled
// connector. The verifier reports checks the connector ran under its own
// identity; cluster credentials never reach the control plane.
type ClusterResolver func(context.Context, ports.Principal, work.ID, work.ID) (ClusterBinding, error)

type ClusterBinding struct {
	OrganizationID work.ID
	ClusterID      work.ID
	Target         runtime.TargetRef
	Verifier       runtime.ClusterVerifier
	CheckedAt      time.Time
}

func (s *strictServer) verifyCluster(ctx context.Context, request server.VerifyClusterRequestObject) (server.VerifyClusterResponseObject, error) {
	if s.deps.ResolveCluster == nil {
		// Unconfigured verification is unavailable, not a failed check.
		return nil, errcode.PLATFORM002
	}
	organization, orgErr := work.ParseID(request.OrgId.String())
	cluster, clusterErr := work.ParseID(request.ClusterId.String())
	if orgErr != nil || clusterErr != nil {
		return nil, errcode.RES001
	}
	if fleet := s.deps.Fleet; fleet != nil {
		scope, err := fleet.scope(ctx, request.OrgId, server.UID{}, server.UID{})
		if err != nil {
			return nil, err
		}
		if err := fleet.authorizeRead(ctx, "verifyCluster", scope, cluster); err != nil {
			return nil, err
		}
	}
	binding, err := s.deps.ResolveCluster(ctx, Principal(ctx), organization, cluster)
	if err != nil {
		return nil, err
	}
	if binding.Verifier == nil || binding.OrganizationID != organization || binding.ClusterID != cluster ||
		binding.Target.TargetID == (work.ID{}) || binding.Target.AgentID == (work.ID{}) {
		return nil, errcode.RES001
	}
	if binding.Target.Kind != work.RuntimeKubernetes {
		return nil, errcode.RUN001
	}
	capabilities, err := binding.Verifier.VerifyCluster(ctx, binding.Target)
	if errors.Is(err, errcode.RES001) {
		return nil, err
	}
	if err != nil || len(capabilities.Diagnostics) != 0 {
		return nil, errcode.RUN002
	}
	checkedAt := binding.CheckedAt
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}
	return server.VerifyCluster200JSONResponse{
		CheckedAt:  checkedAt,
		Conditions: []server.Condition{{Type: "ClusterVerified", Status: "True", Reason: "ChecksPassed", LastTransitionTime: checkedAt}},
	}, nil
}
