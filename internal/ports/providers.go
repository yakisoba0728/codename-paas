package ports

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

type (
	PlanRef             = PlanID
	SecretPurpose       string
	StagedValueRef      ID
	ApprovedValueRef    ID
	AgentRef            ID
	ProviderAccountRef  ID
	ZoneRef             ID
	PlacementGroupRef   ID
	SourceConnectionRef ID
	InstallationRef     ID
	ProviderRecordRef   string
	ProviderTunnelRef   string
	Hostname            string
	TagSet              []string
	ApprovedGitRef      string
	TrustedMetadataRef  Digest
	ReleaseRef          string
)

type SecretVersionRef struct {
	SecretID  ID
	VersionID ID
	Purpose   SecretPurpose
}

type SecretFilter struct{ Purpose SecretPurpose }
type SecretMetadataPage struct {
	Versions   []SecretVersionRef
	NextCursor string
}

type SealedValue struct {
	KeyID      Digest
	Ciphertext []byte
}

type VerifiedProviderAction struct {
	Step    ApprovedStepRef
	Account ProviderAccountRef
	Secret  SecretVersionRef
}

type CredentialSink func(func([]byte) error) error
type JoinSink func([]byte) error

type ScopeReport struct {
	Verified bool
	Account  ProviderAccountRef
	Zone     ZoneRef
}

type ExpectedRecord struct {
	Zone        ZoneRef
	Host        Hostname
	Type        string
	Value       string
	OwnerMarker string
}

type OwnedRecordIntent struct {
	Record ExpectedRecord
	Proxy  bool
}

type ProviderRecordState struct {
	Ref    ProviderRecordRef
	Record ExpectedRecord
}

type OwnedTunnelIntent struct {
	Account ProviderAccountRef
	Owner   OwnerProof
}

type OwnerProof struct {
	InstallationID ID
	Marker         string
}

type IngressIntent struct {
	Version      uint64
	Host         Hostname
	Target       netip.AddrPort
	HTTP01Target netip.AddrPort
}

type ConfigurationReceipt struct{ Version uint64 }

type ConnectorObservation struct {
	Connected  bool
	ObservedAt time.Time
}

type RotationEvidence struct {
	Previous SecretVersionRef
	Current  SecretVersionRef
}

type SealedProviderMaterial struct {
	Version SecretVersionRef
	Sealed  SealedValue
}

type ApprovedProviderMaterial struct {
	Scope            model.ScopeRef
	Step             ApprovedStepRef
	Version          SecretVersionRef
	Account          ProviderAccountRef
	Target           ID
	Previous         ID
	ExpiresAt        time.Time
	Recorded         bool
	AttemptStartedAt time.Time
	CheckSend        ProviderSendCheck
	Reissued         bool
}

type ProviderMaterialApproval func(context.Context, ApprovedStepRef) (ApprovedProviderMaterial, error)

// ProviderMaterialRetry is reserved for an approved version with an adapter-defined recovery policy.
// Connector material issuers and recovery transactions share the same retry budget.
const MaxConnectorAttempts = 5

func ConnectorRetryDelay(attempt uint32) time.Duration {
	return 30 * time.Second << min(max(attempt, 1)-1, MaxConnectorAttempts-1)
}

type ProviderMaterialRetry struct{ At time.Time }

func (ProviderMaterialRetry) Error() string               { return "approved provider material reissue is pending" }
func (e ProviderMaterialRetry) RetryAfter() time.Duration { return max(time.Second, time.Until(e.At)) }

type ProviderMaterialConflict struct{}

func (ProviderMaterialConflict) Error() string {
	return "provider material acceptance conflicts with the committed version"
}
func (ProviderMaterialConflict) OutcomeUnknown() bool { return true }

type JoinMaterial struct {
	state *joinMaterialState
}

type joinMaterialState struct {
	mu    sync.Mutex
	ref   EnrollmentRef
	value secretvalue.Value
}

var ErrJoinMaterialUnavailable = errors.New("join material is unavailable for this enrollment")

func NewJoinMaterial(ref EnrollmentRef, value secretvalue.Value) (*JoinMaterial, error) {
	if ref.OperationID == (OperationID{}) || ref.NodeID == (ID{}) {
		return nil, ErrJoinMaterialUnavailable
	}
	return &JoinMaterial{state: &joinMaterialState{ref: ref, value: value}}, nil
}

func (m *JoinMaterial) Consume(ref EnrollmentRef, sink JoinSink) error {
	if m == nil || m.state == nil || sink == nil {
		return ErrJoinMaterialUnavailable
	}
	value, err := m.state.take(ref)
	if err != nil {
		return err
	}
	defer value.Destroy()
	return value.Reveal(sink)
}

func (m *joinMaterialState) take(ref EnrollmentRef) (secretvalue.Value, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ref == (EnrollmentRef{}) || m.ref != ref {
		return secretvalue.Value{}, ErrJoinMaterialUnavailable
	}
	value := m.value
	m.ref, m.value = EnrollmentRef{}, secretvalue.Value{}
	return value, nil
}

type VerifiedDelivery struct {
	Source     SourceConnectionRef
	DeliveryID string
	BodyDigest Digest
}

type SourceRevision struct {
	Source SourceConnectionRef
	Ref    ApprovedGitRef
	Commit string
}

type LocalUpgradeAuthorization struct {
	InstallationID ID
	SubjectID      SubjectID
}

type VerifiedRelease struct {
	Release        ReleaseRef
	BinaryDigest   Digest
	MetadataDigest Digest
}

type UpgradeReceipt struct {
	Previous ReleaseRef
	Current  ReleaseRef
}

type NextRecoveryProof struct {
	TrustGeneration work.Generation
	Digest          Digest
}

type OperatorAttestation struct {
	SubjectID SubjectID
	At        time.Time
}

// ProviderTunnelFinalizer is the API-owned cleanup for a worker-observed deletion.
type ProviderTunnelFinalizer interface {
	FinalizeTunnel(context.Context, ID, OperationID) error
}

const MaxConnectorAttempts = 5

func ConnectorRetryDelay(attempt uint32) time.Duration {
	return 30 * time.Second << min(max(attempt, 1)-1, MaxConnectorAttempts-1)
}
