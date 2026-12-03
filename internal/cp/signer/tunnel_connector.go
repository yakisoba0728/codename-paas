package signer

import (
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

// PinTunnelRemote fixes the remote tunnel identity a delivery may name. The
// identity comes from the first delivery this signer signed for the tunnel;
// an approved connect establishes it with its own proposal. The worker's
// observation of the remote identity is never an authority here.
func PinTunnelRemote(binding ports.TunnelConnectorBinding, firstSigned, proposed []byte, establish bool) (ports.TunnelConnectorBinding, error) {
	if binding.Retire {
		return binding, nil
	}
	source := firstSigned
	if len(source) == 0 {
		if !establish {
			return binding, errcode.TUN001
		}
		source = proposed
	}
	input, err := workcodec.DecodeSignerInput(source)
	if err != nil {
		return binding, errcode.TUN001
	}
	action, _, err := input.TunnelConnector(work.ResourceRef{ID: binding.Tunnel, Generation: binding.Generation, Fence: binding.Fence})
	if err != nil || action.Kind() != work.ActionEnsureTunnelConnector {
		return binding, errcode.TUN001
	}
	binding.Remote = action.Remote
	return binding, nil
}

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
