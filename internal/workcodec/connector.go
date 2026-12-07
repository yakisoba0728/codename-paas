package workcodec

import (
	"encoding/hex"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"strings"
)

const (
	TunnelConnectorCapability = "tunnel-connector"
	OrgWorkScope              = agentv1.WorkScope_WORK_SCOPE_ORGANIZATION
	EnsureConnectorWork       = agentv1.Action_ACTION_ENSURE_TUNNEL_CONNECTOR
	RetireConnectorWork       = agentv1.Action_ACTION_RETIRE_TUNNEL_CONNECTOR
)

func TunnelConnectorRequirement() ActionRequirement {
	return ActionRequirement{Version: "0.3.0", Capability: TunnelConnectorCapability}
}

type TunnelConnectorAction struct {
	resource                                work.ResourceRef
	Group, Version, Secret, Remote, Session work.ID
	key                                     work.Digest
	sealed                                  []byte
	enrollment                              work.Generation
}

func (a TunnelConnectorAction) Kind() work.ActionKind {
	if len(a.sealed) == 0 {
		return work.ActionRetireTunnelConnector
	}
	return work.ActionEnsureTunnelConnector
}

func (a TunnelConnectorAction) Resource() work.ResourceRef { return a.resource }

func (a TunnelConnectorAction) Delivery(verified work.VerifiedEnvelope) ([]byte, work.Digest, []byte, error) {
	header, err := TunnelTokenBinding(verified.Key(), verified.Target().AgentID, a.Secret, a.Version, a.enrollment, a.key)
	return a.sealed, a.key, header, err
}

func BindTunnelConnector(envelope *SignedEnvelope) (work.VerifiedEnvelope, error) {
	if envelope == nil || envelope.Role != EdgeRole || envelope.TargetKind != ServerTarget ||
		envelope.Scope != agentv1.WorkScope_WORK_SCOPE_ORGANIZATION || CheckEnvelopeDigests(envelope) != nil {
		return work.VerifiedEnvelope{}, ErrWorkDenied
	}
	key, agent, resource, err := edgeRouteIDs(envelope)
	if err != nil {
		return work.VerifiedEnvelope{}, err
	}
	action, err := decodeTunnelConnector(envelope.Input, resource)
	if err != nil {
		return work.VerifiedEnvelope{}, err
	}
	action.enrollment = work.Generation(envelope.EnrollmentGeneration)
	target := work.TargetRef{Kind: work.RuntimeDocker, TargetID: key.TargetID, AgentID: agent}
	return work.BindVerifiedEnvelope(key, target, work.TypedAction(action), work.Digest(envelope.WorkDigest))
}

func decodeTunnelConnector(input *agentv1.WorkInput, resource work.ResourceRef) (TunnelConnectorAction, error) {
	if retire := input.GetRetireTunnelConnector(); retire != nil {
		return decodeRetireConnector(retire, resource)
	}
	ensure := input.GetEnsureTunnelConnector()
	if !work.ValidResource(resource) || ensure.GetTunnelId() != resource.ID.String() || !ensureConnectorShape(ensure) {
		return TunnelConnectorAction{}, ErrWorkDenied
	}
	group, groupOK := nonZeroID(ensure.GetGroupId())
	version, versionOK := nonZeroID(ensure.GetConnectorToken().GetVersionId())
	secret, secretOK := nonZeroID(ensure.GetSecretId())
	remote, remoteOK := nonZeroID(ensure.GetRemoteTunnelId())
	if !groupOK || !versionOK || !secretOK || !remoteOK {
		return TunnelConnectorAction{}, ErrWorkDenied
	}
	var session work.ID
	if ensure.GetReconnectSessionId() != "" {
		var ok bool
		if session, ok = nonZeroID(ensure.GetReconnectSessionId()); !ok {
			return TunnelConnectorAction{}, ErrWorkDenied
		}
	}
	return TunnelConnectorAction{resource: resource, Group: group, Version: version, Secret: secret, Remote: remote, Session: session,
		key: work.Digest(ensure.DeliveryKeyId), sealed: ensure.SealedValue}, nil
}

// ensureConnectorShape checks that the connector runs the pinned image without
// registry credentials and receives one file-delivered token sealed to a
// 32-byte delivery key.
func ensureConnectorShape(ensure *agentv1.EnsureTunnelConnector) bool {
	image, token := ensure.GetImage(), ensure.GetConnectorToken()
	repository, digest, _ := strings.Cut(work.TunnelConnectorImage, "@sha256:")
	sealed := len(ensure.GetSealedValue())
	return image.GetRepository() == repository && hex.EncodeToString(image.GetDigest()) == digest &&
		image.GetCredentialVersionId() == "" && token.GetPurpose() == "connector" && token.GetKey() == "token" &&
		token.GetDelivery() == agentv1.SecretDeliveryMode_SECRET_DELIVERY_MODE_FILE &&
		sealed != 0 && sealed <= 8192 && len(ensure.GetDeliveryKeyId()) == 32
}

// nonZeroID parses value and rejects the zero ID. Unlike validTransitionID it
// does not require the canonical spelling.
func nonZeroID(value string) (work.ID, bool) {
	id, err := work.ParseID(value)
	return id, err == nil && id != (work.ID{})
}

func decodeRetireConnector(input *agentv1.RetireTunnelConnector, resource work.ResourceRef) (TunnelConnectorAction, error) {
	group, err := work.ParseID(input.GetGroupId())
	if err != nil || group == (work.ID{}) || !work.ValidResource(resource) || input.GetTunnelId() != resource.ID.String() {
		return TunnelConnectorAction{}, ErrWorkDenied
	}
	var keep work.ID
	if input.GetKeepVersionId() != "" {
		keep, err = work.ParseID(input.GetKeepVersionId())
		if err != nil || keep == (work.ID{}) {
			return TunnelConnectorAction{}, ErrWorkDenied
		}
	}
	return TunnelConnectorAction{resource: resource, Group: group, Version: keep}, nil
}

func EncodeTunnelConnector(tunnel, group, remote, secret, version, session work.ID, deliveryKey work.Digest, sealed []byte, retire bool) ([]byte, error) {
	input := new(agentv1.WorkInput)
	if retire {
		input.Action = &agentv1.WorkInput_RetireTunnelConnector{RetireTunnelConnector: &agentv1.RetireTunnelConnector{
			TunnelId: tunnel.String(), GroupId: group.String(), KeepVersionId: optionalSignerID(version),
		}}
	} else {
		repository, pin, _ := strings.Cut(work.TunnelConnectorImage, "@sha256:")
		digest, err := hex.DecodeString(pin)
		if err != nil {
			return nil, err
		}
		input.Action = &agentv1.WorkInput_EnsureTunnelConnector{EnsureTunnelConnector: &agentv1.EnsureTunnelConnector{
			TunnelId: tunnel.String(), GroupId: group.String(), RemoteTunnelId: remote.String(), SecretId: secret.String(),
			DeliveryKeyId: deliveryKey[:], SealedValue: sealed, ReconnectSessionId: optionalSignerID(session),
			Image: &agentv1.ImageReference{Repository: repository, Digest: digest},
			ConnectorToken: &agentv1.SecretVersionRef{VersionId: version.String(), Purpose: "connector", Key: "token",
				Delivery: agentv1.SecretDeliveryMode_SECRET_DELIVERY_MODE_FILE},
		}}
	}
	return Canonical(input)
}

func TunnelTokenBinding(key work.WorkKey, agent, secret, version work.ID, enrollment work.Generation, deliveryKey work.Digest) ([]byte, error) {
	return Canonical(&agentv1.SecretDeliveryBinding{
		InstallationId: key.InstallationID.String(), OrgId: key.OrganizationID.String(),
		AgentId: agent.String(), TargetId: key.TargetID.String(),
		EnrollmentGeneration: uint64(enrollment), DeliveryKeyId: deliveryKey[:],
		SecretId: secret.String(), SecretVersionId: version.String(), Purpose: "connector",
		OperationId: key.OperationID.String(), Step: uint32(key.Step),
	})
}

func (i SignerInput) TunnelConnector(resource work.ResourceRef) (TunnelConnectorAction, work.Digest, error) {
	action, err := decodeTunnelConnector(i.message, resource)
	return action, action.key, err
}

func AddTunnelConnectorObservations(receipt *Receipt, observations []work.TunnelConnectorObservation) {
	for _, observation := range observations {
		receipt.TunnelConnectors = append(receipt.TunnelConnectors, &agentv1.TunnelConnectorObservation{
			ConnectorId: observation.ID.String(), Current: observation.Current,
		})
	}
}
