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
type ClusterResolver func(context.Context, ports.Principal, work.ID, work.ID) (ClusterBinding, error)

type ClusterBinding struct {
	OrganizationID work.ID
	ClusterID      work.ID
	Target         runtime.TargetRef
	Verifier       runtime.ClusterVerifier
}

func (resolve ClusterResolver) Verify(ctx context.Context, principal ports.Principal, request server.VerifyClusterRequestObject) (server.Verification, error) {
	organization, cluster := work.ID(request.OrgId), work.ID(request.ClusterId)
	binding, err := resolve(ctx, principal, organization, cluster)
	if err != nil {
		return server.Verification{}, err
	}
	if binding.Verifier == nil || binding.OrganizationID != organization || binding.ClusterID != cluster ||
		binding.Target.TargetID == (work.ID{}) || binding.Target.AgentID == (work.ID{}) {
		return server.Verification{}, errcode.RES001
	}
	if binding.Target.Kind != work.RuntimeKubernetes {
		return server.Verification{}, errcode.RUN001
	}
	capabilities, err := binding.Verifier.VerifyCluster(ctx, binding.Target)
	if errors.Is(err, errcode.RES001) {
		return server.Verification{}, err
	}
	if err != nil || len(capabilities.Diagnostics) != 0 {
		return server.Verification{}, errcode.RUN002
	}
	now := time.Now().UTC()
	return server.Verification{
		CheckedAt:  now,
		Conditions: []server.Condition{{Type: "ClusterVerified", Status: "True", Reason: "ChecksPassed", LastTransitionTime: now}},
	}, nil
}
