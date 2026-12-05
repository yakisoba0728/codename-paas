package signer

import (
	"crypto/ed25519"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

type EdgeWork struct {
	envelope workcodec.SignerEnvelope
}

func (e EdgeWork) Digest() work.Digest { return e.envelope.WorkDigest }

func PrepareEdgeWork(binding ports.EdgeWorkBinding, raw []byte) (EdgeWork, error) {
	message, err := workcodec.DecodeEnvelopeInput(raw)
	if err != nil {
		return EdgeWork{}, errcode.ROUTE002
	}
	resource := work.ResourceRef{ID: binding.Route, Generation: binding.Generation, Fence: binding.Fence}
	role := work.RoleEdge
	if binding.Kubernetes {
		// A K Gateway route goes to the cluster connector of the group's only
		// cluster target. The connector checks the signed Gateway binding.
		route, err := workcodec.DecodeKubernetesRoute(message, resource)
		if err != nil || route.Hostname != binding.Host || route.Group != binding.Group || route.Remove != binding.Remove ||
			binding.Profile != "gateway" {
			return EdgeWork{}, errcode.ROUTE002
		}
		role = work.RoleClusterConnector
	} else {
		route, err := workcodec.DecodeEdgeRoute(message, resource)
		if err != nil || string(route.Intent.Hostname) != binding.Host || message.GetApplyRoute().GroupId != binding.Group.String() ||
			route.Remove != binding.Remove || route.Profile != binding.Profile {
			return EdgeWork{}, errcode.ROUTE002
		}
	}
	input, err := workcodec.DecodeSignerInput(raw)
	if err != nil {
		return EdgeWork{}, errcode.ROUTE002
	}
	envelope, err := workcodec.PrepareSignerEnvelope(workcodec.SignerEnvelope{
		WorkAuthorization: workcodec.WorkAuthorization{
			WorkAttempt: workcodec.WorkAttempt{
				OperationID: binding.Operation, AgentID: binding.Agent, TargetID: binding.Target, Step: binding.Step,
				TrustGeneration: binding.Trust, EnrollmentGeneration: binding.Enrollment,
				ResourceGeneration: resource.Generation, ResourceFence: resource.Fence,
			},
			InputDigest: input.Digest, PolicyGeneration: binding.Policy,
		},
		InstallationID: binding.Installation, OrganizationID: binding.Organization, ProjectID: binding.Project,
		EnvironmentID: binding.Environment, ResourceID: binding.Route, ClusterTarget: binding.Kubernetes,
		Role: role, Scope: work.ScopeEnvironment, Input: input,
	})
	if err != nil {
		return EdgeWork{}, errcode.ROUTE002
	}
	return EdgeWork{envelope}, nil
}

func (e EdgeWork) Sign(fence ports.LeaseFence, issued, expires time.Time, keyID string, nonce [32]byte,
	prior []byte, key SigningKey) (ports.SignedEnvelope, []byte, error) {
	envelope := e.envelope
	if envelope.WorkDigest != fence.WorkDigest {
		return ports.SignedEnvelope{}, nil, errcode.AGENT003
	}
	envelope.Attempt, envelope.Sequence = fence.Attempt, uint64(fence.Attempt)
	envelope.LeaseFence, envelope.IssuedAt, envelope.ExpiresAt, envelope.KeyID = fence.Token, issued, expires, keyID
	body, err := envelope.SigningInput(nonce)
	if err != nil {
		return ports.SignedEnvelope{}, nil, err
	}
	signature := prior
	if len(signature) == 0 {
		signature, err = key.Sign(body)
		if err != nil {
			return ports.SignedEnvelope{}, nil, err
		}
	}
	public := key.PublicKey()
	if !ed25519.Verify(public[:], body, signature) {
		return ports.SignedEnvelope{}, nil, errcode.AGENT003
	}
	encoded, err := envelope.EncodeSigned(nonce, signature)
	return ports.SignedEnvelope(ports.NewWirePayload(encoded)), signature, err
}
