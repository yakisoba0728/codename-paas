package signer

import (
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

func PrepareTunnelConnector(binding ports.TunnelConnectorBinding, raw []byte) (EdgeWork, error) {
	input, err := workcodec.DecodeSignerInput(raw)
	if err != nil {
		return EdgeWork{}, errcode.TUN001
	}
	resource := work.ResourceRef{ID: binding.Tunnel, Generation: binding.Generation, Fence: binding.Fence}
	action, deliveryKey, err := input.TunnelConnector(resource)
	if err != nil || action.Group != binding.Group || action.Version != binding.Version || action.Session != binding.Session ||
		(action.Kind() == work.ActionRetireTunnelConnector) != binding.Retire {
		return EdgeWork{}, errcode.TUN001
	}
	if !binding.Retire && (action.Remote != binding.Remote || action.Secret != binding.Secret || deliveryKey != binding.DeliveryKey) {
		return EdgeWork{}, errcode.TUN001
	}
	envelope, err := workcodec.PrepareSignerEnvelope(workcodec.SignerEnvelope{
		WorkAuthorization: workcodec.WorkAuthorization{
			WorkAttempt: workcodec.WorkAttempt{
				OperationID: binding.Operation, AgentID: binding.Agent, TargetID: binding.Target, Step: binding.Step,
				TrustGeneration: binding.Trust, EnrollmentGeneration: binding.Enrollment,
				ResourceGeneration: binding.Generation, ResourceFence: binding.Fence,
			},
			InputDigest: input.Digest, PolicyGeneration: binding.Policy,
		},
		InstallationID: binding.Installation, OrganizationID: binding.Organization, ResourceID: binding.Tunnel,
		Role: work.RoleEdge, Scope: work.ScopeOrganization, Input: input,
	})
	return EdgeWork{envelope}, err
}
