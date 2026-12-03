package bootstrap

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type retiredSealStore struct {
	stageTx, auditTx ports.TenantTx
	auditPurpose     ports.SecretPurpose
	auditErr         error
	sealed           ports.SealedSecretStage
}

func (s *retiredSealStore) StageSecretValue(_ context.Context, tx ports.TenantTx, _ ports.PlanRef,
	seal func(ports.SecretStageIntent) (ports.SealedSecretStage, error)) (ports.StagedValueRef, error) {
	s.stageTx = tx
	const versionByte = 17
	secret := work.ID{6: 0x40, 8: 0x80, 15: versionByte}
	var err error
	s.sealed, err = seal(ports.SecretStageIntent{Version: ports.SecretVersionRef{Purpose: "runtime", SecretID: secret, VersionID: secret}})
	return ports.StagedValueRef{}, err
}

func (s *retiredSealStore) RecordRetiredSecretUse(_ context.Context, tx ports.TenantTx, purpose ports.SecretPurpose) error {
	s.auditTx, s.auditPurpose = tx, purpose
	return s.auditErr
}

type sealerTestTx struct{ ports.TenantTx }

func TestSupplySealerRecoversAndAuditsRetiredKeyInStageTransaction(t *testing.T) {
	public, private, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	private.Destroy()
	ring, err := secrets.NewPublicKeyring(map[ports.SecretPurpose]string{"runtime": public})
	requireKeyTest(t, err)
	id := ring.ActiveKeyIDs()["runtime"]
	isOffline := true
	agreement := &recipientAgreement{clock: clock.Real{}, read: func() (*secrets.StorageKeyring, error) { return ring, nil },
		worker: func(context.Context, map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
			if isOffline {
				return nil, cpipc.ErrUnavailable
			}
			return map[ports.SecretPurpose]ports.SecretKeyIDs{"runtime": {Active: "new", Retired: []string{id}}}, nil
		}}
	store := &retiredSealStore{}
	tx := &sealerTestTx{}
	value := secretvalue.New([]byte("fixture"))
	defer value.Destroy()
	seal := supplySealer(store, work.Digest{1}, agreement)
	if err := seal(t.Context(), tx, ports.PlanRef{}, value); !errors.Is(err, errcode.PLATFORM002) || store.auditTx != nil {
		t.Fatalf("offline sealing returned %v", err)
	}
	isOffline = false
	requireKeyTest(t, seal(t.Context(), tx, ports.PlanRef{}, value))
	if store.auditTx != store.stageTx || store.auditPurpose != "runtime" || store.sealed.Payload.KeyID != id {
		t.Fatal("retired key seal did not record a warning in its stage transaction")
	}
	store.auditErr = errors.New("warning unavailable")
	if err := seal(t.Context(), tx, ports.PlanRef{}, value); !errors.Is(err, errcode.PLATFORM002) || len(store.sealed.Payload.Data) != 0 {
		t.Fatalf("warning failure allowed sealing: %v", err)
	}
}
