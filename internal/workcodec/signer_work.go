package workcodec

import (
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// SignerInput keeps all canonical work fields, including those the signer does not inspect.
type SignerInput struct {
	message *agentv1.WorkInput
	Action  work.ActionKind
	Digest  work.Digest
}

type BuildSource struct {
	ConnectionID, RepositoryID, Ref, Commit string
	VerifyMembership                        bool
}

type DeliveryTarget struct {
	DestinationRef, SecretID, VersionID, Purpose string
	KeyID                                        work.Digest
	HasCiphertext                                bool
}

func DecodeSignerInput(raw []byte) (SignerInput, error) {
	message := new(agentv1.WorkInput)
	if err := decodeInto(raw, message); err != nil {
		return SignerInput{}, err
	}
	action, err := InputAction(message)
	if err != nil {
		return SignerInput{}, err
	}
	digest, err := InputDigest(message)
	if err != nil {
		return SignerInput{}, err
	}
	return SignerInput{message: message, Action: action, Digest: digest}, nil
}

func (i SignerInput) BuildSource() (BuildSource, bool) {
	b := i.message.GetRunBuild()
	if b == nil {
		return BuildSource{}, false
	}
	return BuildSource{
		ConnectionID: b.SourceConnectionId, RepositoryID: b.RepositoryId,
		Ref: b.SourceRef, Commit: b.SourceCommit, VerifyMembership: b.VerifyGitMembership,
	}, true
}

func (i SignerInput) RestartOrdinal() uint64 {
	return i.message.GetEnsureRevision().GetRestartOrdinal()
}

func (i SignerInput) IsKubernetesRestart() bool {
	return i.message.GetEnsureRevision().GetKubernetesStage() == KubernetesRestart
}

// RetiredOrdinal is the restart ordinal of the instance a retirement removes.
func (i SignerInput) RetiredOrdinal() uint64 {
	return i.message.GetRetireRevision().GetRestartOrdinal()
}

func (i SignerInput) DeliveryTarget() (DeliveryTarget, bool) {
	d := i.message.GetDeliverSecret()
	if d == nil {
		return DeliveryTarget{}, false
	}
	key, _ := signerDigest(d.DeliveryKeyId)
	return DeliveryTarget{
		DestinationRef: d.DestinationRef, SecretID: d.SecretId, KeyID: key,
		VersionID: d.Secret.GetVersionId(), Purpose: d.Secret.GetPurpose(),
		HasCiphertext: len(d.SealedValue) != 0,
	}, true
}

// WorkAttempt contains the fields that must agree between a work envelope and its receipt.
type WorkAttempt struct {
	OperationID, AgentID, TargetID                            work.ID
	Step                                                      work.StepNumber
	Sequence                                                  uint64
	WorkDigest                                                work.Digest
	TrustGeneration, EnrollmentGeneration, ResourceGeneration work.Generation
	LeaseFence, ResourceFence                                 work.ResourceFence
	Attempt                                                   uint32
}

type WorkAuthorization struct {
	WorkAttempt
	InputDigest      work.Digest
	PolicyGeneration work.Generation
	KeyID            string
	ExpiresAt        time.Time
}

type SignerEnvelope struct {
	WorkAuthorization
	InstallationID, OrganizationID, ProjectID, EnvironmentID, ResourceID work.ID
	ClusterTarget                                                        bool
	Role                                                                 work.AgentRole
	Scope                                                                work.ScopeKind
	IssuedAt                                                             time.Time
	Input                                                                SignerInput
}

func PrepareSignerEnvelope(e SignerEnvelope) (SignerEnvelope, error) {
	message := e.wire()
	digest, err := WorkDigest(message)
	if err != nil {
		return SignerEnvelope{}, err
	}
	e.WorkDigest, message.WorkDigest = digest, digest[:]
	if err := CheckEnvelopeDigests(message); err != nil {
		return SignerEnvelope{}, err
	}
	return e, nil
}

func (e SignerEnvelope) SigningInput(nonce [32]byte) ([]byte, error) {
	message := e.wire()
	message.Nonce = nonce[:]
	return SigningInput(message)
}

func (e SignerEnvelope) EncodeSigned(nonce [32]byte, signature []byte) ([]byte, error) {
	message := e.wire()
	message.Nonce, message.Signature = nonce[:], signature
	return Canonical(message)
}

func (e SignerEnvelope) wire() *agentv1.SignedEnvelope {
	target := agentv1.TargetKind_TARGET_KIND_SERVER
	if e.ClusterTarget {
		target = agentv1.TargetKind_TARGET_KIND_CLUSTER
	}
	return &agentv1.SignedEnvelope{
		InstallationId: e.InstallationID.String(), OrgId: e.OrganizationID.String(),
		ProjectId: optionalSignerID(e.ProjectID), EnvironmentId: optionalSignerID(e.EnvironmentID),
		AgentId: e.AgentID.String(), TargetKind: target, TargetId: e.TargetID.String(),
		Role: agentv1.AgentRole(e.Role), Action: agentv1.Action(e.Input.Action), InputDigest: e.InputDigest[:],
		PolicyGeneration: uint64(e.PolicyGeneration), EnrollmentGeneration: uint64(e.EnrollmentGeneration),
		TrustGeneration: uint64(e.TrustGeneration), OperationId: e.OperationID.String(), Step: uint32(e.Step),
		Sequence: e.Sequence, IssuedAt: timestamppb.New(e.IssuedAt), ExpiresAt: timestamppb.New(e.ExpiresAt),
		KeyId: e.KeyID, WorkDigest: e.WorkDigest[:], LeaseFence: uint64(e.LeaseFence), Input: e.Input.message,
		SigningFormat: 1, ProtocolVersion: 1, ResourceGeneration: uint64(e.ResourceGeneration),
		Scope: agentv1.WorkScope(e.Scope), ResourceId: e.ResourceID.String(), ResourceFence: uint64(e.ResourceFence),
		Attempt: e.Attempt,
	}
}

type SignedWork struct {
	WorkAuthorization
	OrganizationID, ResourceID work.ID
	Action                     work.ActionKind
	Evidence                   SignatureEvidence
}

func DecodeSignedWork(raw []byte) (SignedWork, error) {
	message := new(agentv1.SignedEnvelope)
	if err := decodeInto(raw, message); err != nil {
		return SignedWork{}, err
	}
	if err := CheckEnvelopeDigests(message); err != nil {
		return SignedWork{}, err
	}
	if message.ExpiresAt == nil {
		return SignedWork{}, ErrNonCanonical
	}
	evidence, err := newSignatureEvidence(message, message.Signature)
	if err != nil {
		return SignedWork{}, err
	}
	action, err := InputAction(message.Input)
	if err != nil {
		return SignedWork{}, err
	}
	return SignedWork{
		OrganizationID: signerID(message.OrgId), ResourceID: signerID(message.ResourceId), Action: action,
		WorkAuthorization: WorkAuthorization{
			WorkAttempt: WorkAttempt{
				OperationID: signerID(message.OperationId), AgentID: signerID(message.AgentId),
				TargetID: signerID(message.TargetId), Step: work.StepNumber(message.Step), Sequence: message.Sequence,
				WorkDigest: work.Digest(message.WorkDigest), TrustGeneration: work.Generation(message.TrustGeneration),
				EnrollmentGeneration: work.Generation(message.EnrollmentGeneration), ResourceGeneration: work.Generation(message.ResourceGeneration),
				LeaseFence: work.ResourceFence(message.LeaseFence), ResourceFence: work.ResourceFence(message.ResourceFence),
				Attempt: message.Attempt,
			},
			InputDigest: work.Digest(message.InputDigest), KeyID: message.KeyId,
			PolicyGeneration: work.Generation(message.PolicyGeneration), ExpiresAt: message.ExpiresAt.AsTime(),
		},
		Evidence: evidence,
	}, nil
}

func optionalSignerID(id work.ID) string {
	if id == (work.ID{}) {
		return ""
	}
	return id.String()
}

func signerID(s string) work.ID {
	// Decode has already checked the spelling of present UUID fields.
	id, _ := work.ParseID(s)
	return id
}

func signerDigest(raw []byte) (work.Digest, bool) {
	if len(raw) != len(work.Digest{}) {
		return work.Digest{}, false
	}
	return work.Digest(raw), true
}
