package secrets

import (
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/ports"
)

func (r *StorageKeyring) RewrapApprovedStage(stage ports.ApprovedSecretStage) (ports.StorageCiphertext, error) {
	if r == nil || !validVersion(stage.Version) {
		return ports.StorageCiphertext{}, ErrBinding
	}
	record := StageRecord{ID: stage.Stage, Plan: stage.Plan, ExpiresAt: stage.ExpiresAt, Payload: Ciphertext(stage.Payload)}
	payload, err := r.rewrapStage(stage.Scope, stage.Owner, record, stage.Version)
	return ports.StorageCiphertext(payload), err
}

func (r *StorageKeyring) rewrapStage(scope model.ScopeRef, owner ports.SubjectID, stage StageRecord, version ports.SecretVersionRef) (Ciphertext, error) {
	value, err := decryptStorage(r, version.Purpose, stageContext(scope, owner, stage, version.Purpose), stage.Payload)
	if err != nil {
		return Ciphertext{}, err
	}
	defer value.Destroy()
	var payload Ciphertext
	if err := value.Reveal(func(raw []byte) error {
		var sealErr error
		payload, sealErr = encryptStorage(r, version.Purpose, versionContext(scope, version), raw)
		return sealErr
	}); err != nil {
		return Ciphertext{}, ErrSeal
	}
	return payload, nil
}
