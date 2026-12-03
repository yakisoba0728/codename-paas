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
// connector. Credentials and the connector identity come from that registration.
type ClusterResolver func(context.Context, ports.Principal, work.ID, work.ID) (runtime.ClusterVerifier, runtime.TargetRef, error)

func (s *strictServer) verifyCluster(ctx context.Context, request server.VerifyClusterRequestObject) (server.VerifyClusterResponseObject, error) {
	if s.deps.ResolveCluster == nil {
		return nil, errcode.RES001
	}
	organization, orgErr := work.ParseID(request.OrgId.String())
	cluster, clusterErr := work.ParseID(request.ClusterId.String())
	if orgErr != nil || clusterErr != nil {
		return nil, errcode.RES001
	}
	verifier, target, err := s.deps.ResolveCluster(ctx, Principal(ctx), organization, cluster)
	if err != nil {
		return nil, err
	}
	if verifier == nil || target.TargetID != cluster {
		return nil, errcode.RES001
	}
	if target.Kind != work.RuntimeKubernetes {
		return nil, errcode.RUN001
	}
	capabilities, err := verifier.VerifyCluster(ctx, target)
	if errors.Is(err, errcode.RES001) {
		return nil, err
	}
	if err != nil || len(capabilities.Diagnostics) != 0 {
		return nil, errcode.RUN002
	}
	now := time.Now().UTC()
	return server.VerifyCluster200JSONResponse{
		CheckedAt:  now,
		Conditions: []server.Condition{{Type: "ClusterVerified", Status: "True", Reason: "ChecksPassed", LastTransitionTime: now}},
	}, nil
}
