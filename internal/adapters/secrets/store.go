package secrets

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/ports"
)

type StageRecord struct {
	ID        ports.StagedValueRef
	Plan      ports.PlanRef
	ExpiresAt time.Time
	Payload   Ciphertext
	mac       ports.Digest
}

// RequestMAC is for the staged_secret_values row only.
func (r StageRecord) RequestMAC() ports.Digest { return r.mac }

func (StageRecord) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte("[REDACTED]")) }
func (StageRecord) MarshalJSON() ([]byte, error)   { return nil, ErrStore }
func (StageRecord) MarshalYAML() (any, error)      { return nil, ErrStore }
func (StageRecord) MarshalText() ([]byte, error)   { return nil, ErrStore }

type StageIntent struct {
	Plan  ports.ChangePlan
	Value ports.StagedValueRef
}

type Promotion struct {
	Approval ports.ApprovedValueRef
	Plan     ports.PlanRef
	Owner    ports.SubjectID
	Stage    StageRecord
	Version  ports.SecretVersionRef
	Scope    model.ScopeRef
}

// Rows operates on the caller's transaction. StagePlan resolves the stage ID
// allocated when the immutable plan was built. InsertStage may accept a retry
// only for the same plan and request MAC. LockApproved must lock an unconsumed stage
// and resolve a current approval, owner, plan, purpose and destination from trusted rows.
// Promote records the version and consumes the stage atomically under that lock.
type Rows interface {
	StagePlan(context.Context, ports.TenantTx, ports.PlanRef, ports.SecretPurpose) (StageIntent, error)
	InsertStage(context.Context, ports.TenantTx, StageRecord) error
	LockApproved(context.Context, ports.TenantTx, ports.ApprovedValueRef) (Promotion, error)
	Promote(context.Context, ports.TenantTx, Promotion, Ciphertext) error
	ListMetadata(context.Context, ports.TenantTx, ports.SecretFilter) (ports.SecretMetadataPage, error)
}

type Store struct {
	rows  Rows
	keys  *StorageKeyring
	clock ports.Clock
	mac   ports.WriteOnlyValue
}

var _ ports.SecretStore = (*Store)(nil)

func NewStore(rows Rows, keys *StorageKeyring, clock ports.Clock, requestMACKey ports.WriteOnlyValue) (*Store, error) {
	if rows == nil || keys == nil || clock == nil {
		return nil, ErrBinding
	}
	return &Store{rows: rows, keys: keys, clock: clock, mac: requestMACKey}, nil
}

func (s *Store) StageInTx(ctx context.Context, tx ports.TenantTx, ref ports.PlanRef, purpose ports.SecretPurpose, value ports.WriteOnlyValue) (ports.StagedValueRef, error) {
	scope := txScope(tx)
	if !scope.Valid() || ref == (ports.PlanRef{}) || purpose == "" {
		return ports.StagedValueRef{}, ErrBinding
	}
	intent, err := s.rows.StagePlan(ctx, tx, ref, purpose)
	plan := intent.Plan
	if err != nil || intent.Value == (ports.StagedValueRef{}) || plan.ID != ref ||
		plan.Scope != scope.Ref() || plan.Subject != scope.Subject().ID() || !plan.ExpiresAt.After(s.clock.Now()) ||
		(plan.Phase != model.PlanPlanned && plan.Phase != model.PlanAwaitingApproval) {
		return ports.StagedValueRef{}, ErrBinding
	}
	record, err := s.prepareStage(intent, purpose, value, ports.SecretVersionRef{})
	if err != nil {
		return ports.StagedValueRef{}, err
	}
	if err := s.rows.InsertStage(ctx, tx, record); err != nil {
		return ports.StagedValueRef{}, ErrStore
	}
	return record.ID, nil
}

// SealApprovedVersionStage uses the public recipient for the future version.
// The apply transaction can copy this envelope without opening it.
func SealApprovedVersionStage(keys *StorageKeyring, mac ports.WriteOnlyValue, intent ports.SecretStageIntent, value ports.WriteOnlyValue) (ports.SealedSecretStage, error) {
	if keys == nil || !validVersion(intent.Version) {
		return ports.SealedSecretStage{}, ErrBinding
	}
	s := Store{keys: keys, mac: mac}
	record, err := s.prepareStage(StageIntent{Plan: intent.Plan, Value: intent.Stage}, intent.Version.Purpose, value, intent.Version)
	if err != nil {
		return ports.SealedSecretStage{}, err
	}
	return ports.SealedSecretStage{Payload: ports.StorageCiphertext(record.Payload), MAC: record.RequestMAC()}, nil
}

func (s *Store) prepareStage(intent StageIntent, purpose ports.SecretPurpose, value ports.WriteOnlyValue, version ports.SecretVersionRef) (StageRecord, error) {
	plan := intent.Plan
	record := StageRecord{ID: intent.Value, Plan: plan.ID, ExpiresAt: plan.ExpiresAt}
	binding := stageContext(plan.Scope, plan.Subject, record, purpose)
	storageBinding := binding
	if version != (ports.SecretVersionRef{}) {
		if !validVersion(version) || version.Purpose != purpose {
			return StageRecord{}, ErrBinding
		}
		storageBinding = versionContext(plan.Scope, version)
		binding = append(binding, version.SecretID[:]...)
		binding = append(binding, version.VersionID[:]...)
	}
	if err := s.stageValue(&record, purpose, value, binding, storageBinding); err != nil {
		return StageRecord{}, err
	}
	return record, nil
}

func (s *Store) stageValue(record *StageRecord, purpose ports.SecretPurpose, value ports.WriteOnlyValue, binding, storageBinding []byte) error {
	if err := value.Reveal(func(raw []byte) error {
		var err error
		record.Payload, err = encryptStorage(s.keys, purpose, storageBinding, raw)
		if err != nil {
			return err
		}
		return s.mac.Reveal(func(key []byte) error {
			if len(key) < sha256.Size {
				return ErrSeal
			}
			mac := hmac.New(sha256.New, key)
			_, _ = mac.Write(binding)
			_, _ = mac.Write(raw)
			mac.Sum(record.mac[:0])
			return nil
		})
	}); err != nil {
		return ErrSeal
	}
	return nil
}

func (s *Store) PutVersionInTx(ctx context.Context, tx ports.TenantTx, ref ports.ApprovedValueRef) (ports.SecretVersionRef, error) {
	scope := txScope(tx)
	if !scope.Valid() || ref == (ports.ApprovedValueRef{}) {
		return ports.SecretVersionRef{}, ErrBinding
	}
	p, err := s.rows.LockApproved(ctx, tx, ref)
	if err != nil || !p.valid(ref, scope.Ref(), s.clock.Now()) {
		return ports.SecretVersionRef{}, ErrBinding
	}

	value, err := decryptStorage(s.keys, p.Version.Purpose, stageContext(p.Scope, p.Owner, p.Stage, p.Version.Purpose), p.Stage.Payload)
	if err != nil {
		return ports.SecretVersionRef{}, err
	}
	defer value.Destroy()
	var payload Ciphertext
	if err := value.Reveal(func(raw []byte) error {
		var sealErr error
		payload, sealErr = encryptStorage(s.keys, p.Version.Purpose, versionContext(p.Scope, p.Version), raw)
		return sealErr
	}); err != nil {
		return ports.SecretVersionRef{}, ErrSeal
	}
	if err := s.rows.Promote(ctx, tx, p, payload); err != nil {
		return ports.SecretVersionRef{}, ErrStore
	}
	return p.Version, nil
}

func (p Promotion) valid(ref ports.ApprovedValueRef, scope model.ScopeRef, now time.Time) bool {
	return p.Approval == ref && p.Scope == scope && p.Owner != (ports.SubjectID{}) &&
		p.Plan != (ports.PlanRef{}) && p.Stage.Plan == p.Plan && p.Stage.ID != (ports.StagedValueRef{}) &&
		p.Stage.ExpiresAt.After(now) && validVersion(p.Version)
}

func (s *Store) ListMetadata(ctx context.Context, tx ports.TenantTx, filter ports.SecretFilter) (ports.SecretMetadataPage, error) {
	if !txScope(tx).Valid() {
		return ports.SecretMetadataPage{}, ErrBinding
	}
	page, err := s.rows.ListMetadata(ctx, tx, filter)
	if err != nil {
		return ports.SecretMetadataPage{}, ErrStore
	}
	return page, nil
}

func txScope(tx ports.TenantTx) ports.TenantScope {
	if tx == nil {
		return ports.TenantScope{}
	}
	session := tx.Session()
	if session == nil {
		return ports.TenantScope{}
	}
	return session.Scope()
}

func validVersion(ref ports.SecretVersionRef) bool {
	return ref.SecretID != (ports.ID{}) && ref.VersionID != (ports.ID{}) && ref.Purpose != ""
}

func scopeContext(label string, scope model.ScopeRef, purpose ports.SecretPurpose) []byte {
	binding := append([]byte(label), scope.InstallationID[:]...)
	binding = append(binding, scope.OrganizationID[:]...)
	binding = append(binding, scope.ProjectID[:]...)
	binding = append(binding, scope.EnvironmentID[:]...)
	binding = binary.AppendUvarint(binding, uint64(len(purpose)))
	return append(binding, purpose...)
}

func stageContext(scope model.ScopeRef, owner ports.SubjectID, stage StageRecord, purpose ports.SecretPurpose) []byte {
	binding := scopeContext("codename/secret-stage/v1", scope, purpose)
	binding = append(binding, owner[:]...)
	binding = append(binding, stage.Plan[:]...)
	binding = binary.BigEndian.AppendUint64(binding, uint64(stage.ExpiresAt.UnixMicro()))
	return append(binding, stage.ID[:]...)
}

func versionContext(scope model.ScopeRef, ref ports.SecretVersionRef) []byte {
	binding := scopeContext("codename/secret-version/v1", scope, ref.Purpose)
	binding = append(binding, ref.SecretID[:]...)
	return append(binding, ref.VersionID[:]...)
}
