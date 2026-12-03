package secrets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

var errRows = errors.New("test row failure")

type fakeClock struct {
	ports.Clock
	now time.Time
}

func (c fakeClock) Now() time.Time { return c.now }

type fakeTx struct {
	ports.TenantTx
	ports.RLSSession
	scope ports.TenantScope
}

func (f fakeTx) Session() ports.RLSSession { return f }
func (f fakeTx) Scope() ports.TenantScope  { return f.scope }

type fakeRows struct {
	promote  Promotion
	intent   StageIntent
	stage    StageRecord
	payload  Ciphertext
	target   DeliveryGrant
	provider ProviderGrant
	failure  error
}

func (f *fakeRows) StagePlan(context.Context, ports.TenantTx, ports.PlanRef, ports.SecretPurpose) (StageIntent, error) {
	return f.intent, f.failure
}

func (f *fakeRows) InsertStage(_ context.Context, _ ports.TenantTx, record StageRecord) error {
	f.stage = record
	f.promote.Stage = record
	return f.failure
}

func (f *fakeRows) LockApproved(context.Context, ports.TenantTx, ports.ApprovedValueRef) (Promotion, error) {
	return f.promote, f.failure
}

func (f *fakeRows) Promote(_ context.Context, _ ports.TenantTx, _ Promotion, payload Ciphertext) error {
	f.payload = payload
	return f.failure
}

func (f *fakeRows) ListMetadata(context.Context, ports.TenantTx, ports.SecretFilter) (ports.SecretMetadataPage, error) {
	return ports.SecretMetadataPage{Versions: []ports.SecretVersionRef{f.promote.Version}}, f.failure
}

func (f *fakeRows) WithTarget(_ context.Context, _ ports.ApprovedStepRef, _ ports.SecretVersionRef, _ ports.AgentRef, use func(DeliveryGrant) error) error {
	if f.failure != nil {
		return f.failure
	}
	return use(f.target)
}

func (f *fakeRows) WithProvider(_ context.Context, _ ports.VerifiedProviderAction, use func(ProviderGrant) error) error {
	if f.failure != nil {
		return f.failure
	}
	return use(f.provider)
}

func checked[T any](value T, err error) T {
	if err != nil {
		panic("test fixture could not be initialized")
	}
	return value
}

type storeTest struct {
	writer *Store
	worker *Store
	rows   *fakeRows
	tx     fakeTx
}

func testStore(t *testing.T, purpose ports.SecretPurpose) storeTest {
	t.Helper()
	masterPublic, master, err := GenerateMasterKey()
	if err != nil {
		t.Fatal("generate master key")
	}
	defer master.Destroy()
	dataPublic, wrapped, err := GenerateStorageKey(masterPublic, purpose)
	if err != nil {
		t.Fatal("generate storage key")
	}
	apiKeys := checked(NewPublicKeyring(map[ports.SecretPurpose]string{purpose: dataPublic}))
	workerKeys := checked(apiKeys.Unlock(master, map[ports.SecretPurpose][]Ciphertext{purpose: {wrapped}}))
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	subject := checked(model.NewSubject(model.SubjectID{3}, model.SubjectHuman))
	tx := fakeTx{scope: checked(model.NewTenantScope(subject, work.ScopeOrganization, scope))}
	now := time.Now().Truncate(time.Microsecond)
	plan := ports.ChangePlan{ID: ports.PlanID{4}, Scope: scope, Subject: subject.ID(), Phase: model.PlanPlanned, ExpiresAt: now.Add(time.Minute)}
	ref := ports.SecretVersionRef{SecretID: work.ID{7}, VersionID: work.ID{8}, Purpose: purpose}
	rows := &fakeRows{
		intent:  StageIntent{Plan: plan, Value: ports.StagedValueRef{5}},
		promote: Promotion{Approval: ports.ApprovedValueRef{6}, Plan: plan.ID, Owner: subject.ID(), Scope: scope, Version: ref},
	}
	mac := secretvalue.New(bytes.Repeat([]byte{33}, 32))
	t.Cleanup(mac.Destroy)
	clock := fakeClock{now: now}
	return storeTest{checked(NewStore(rows, apiKeys, clock, mac)), checked(NewStore(rows, workerKeys, clock, mac)), rows, tx}
}

func TestStoreRejectsInvalidStageOrPromotion(t *testing.T) {
	s := testStore(t, "runtime")
	ctx := t.Context()
	intent, promotion := s.rows.intent, s.rows.promote
	value := secretvalue.New([]byte("fixture-value"))
	defer value.Destroy()
	if _, err := NewStore(nil, s.worker.keys, s.worker.clock, s.worker.mac); !errors.Is(err, ErrBinding) {
		t.Fatal("missing rows accepted")
	}
	for _, test := range []struct {
		tx    ports.TenantTx
		plan  ports.PlanRef
		value ports.WriteOnlyValue
		err   error
	}{
		{nil, intent.Plan.ID, value, ErrBinding},
		{s.tx, ports.PlanRef{}, value, ErrBinding},
		{s.tx, ports.PlanRef{13}, value, ErrBinding},
		{s.tx, intent.Plan.ID, secretvalue.Value{}, ErrSeal},
	} {
		_, err := s.writer.StageInTx(ctx, test.tx, test.plan, promotion.Version.Purpose, test.value)
		wantError(t, err, test.err)
	}
	_, err := s.writer.StageInTx(ctx, s.tx, intent.Plan.ID, "build", value)
	wantError(t, err, ErrSeal)
	if got := checked(s.writer.StageInTx(ctx, s.tx, intent.Plan.ID, promotion.Version.Purpose, value)); got != intent.Value {
		t.Fatal("wrong stage")
	}
	_, err = s.writer.PutVersionInTx(ctx, s.tx, promotion.Approval)
	wantError(t, err, ErrOpen)
	_, err = s.worker.PutVersionInTx(ctx, nil, promotion.Approval)
	wantError(t, err, ErrBinding)
	_, err = s.worker.PutVersionInTx(ctx, s.tx, ports.ApprovedValueRef{14})
	wantError(t, err, ErrBinding)
	if got := checked(s.worker.PutVersionInTx(ctx, s.tx, promotion.Approval)); got != promotion.Version {
		t.Fatal("wrong version")
	}
	got := checked(s.writer.ListMetadata(ctx, s.tx, ports.SecretFilter{}))
	if len(got.Versions) != 1 || got.Versions[0] != promotion.Version {
		t.Fatal("wrong metadata")
	}
	_, err = s.writer.ListMetadata(ctx, nil, ports.SecretFilter{})
	wantError(t, err, ErrBinding)
	s.rows.failure = errRows
	_, err = s.writer.ListMetadata(ctx, s.tx, ports.SecretFilter{})
	wantError(t, err, ErrStore)
	_, err = s.writer.StageInTx(ctx, s.tx, intent.Plan.ID, promotion.Version.Purpose, value)
	wantError(t, err, ErrBinding)
}

func TestStorageKeyRotationPreservesPurposeBoundVersions(t *testing.T) {
	// Rotation preserves ciphertext sealed with a retired hybrid key.
	masterIdentity := checked(age.GenerateHybridIdentity())
	masterPublic := masterIdentity.Recipient().String()
	master := secretvalue.New([]byte(masterIdentity.String()))
	defer master.Destroy()
	oldIdentity := checked(age.GenerateHybridIdentity())
	oldRecipient := oldIdentity.Recipient().String()
	oldSecret := secretvalue.New([]byte(oldIdentity.String()))
	defer oldSecret.Destroy()
	oldKey := checked(wrapStorageKey(masterIdentity.Recipient(), "runtime", oldSecret))
	nextRecipient, nextKey, err := GenerateStorageKey(masterPublic, "runtime")
	if err != nil {
		t.Fatal("generate next data key")
	}
	old := checked(NewPublicKeyring(map[ports.SecretPurpose]string{"runtime": oldRecipient}))
	next := checked(NewPublicKeyring(map[ports.SecretPurpose]string{"runtime": nextRecipient}))
	worker := checked(UnlockStorageManifest(master, []WrappedStorageKey{
		{Purpose: "runtime", KeyID: checked(StorageKeyID(oldRecipient)), Wrapped: oldKey, State: StorageKeyRetired},
		{Purpose: "runtime", KeyID: checked(StorageKeyID(nextRecipient)), Wrapped: nextKey, State: StorageKeyActive},
	}))
	payload := checked(encryptStorage(old, "runtime", []byte("context"), []byte("value")))
	rotated := checked(encryptStorage(next, "runtime", []byte("context"), []byte("value")))
	if payload.KeyID == rotated.KeyID {
		t.Fatal("new writes used the retired storage key")
	}
	assertOpen(t, worker, payload)
	assertOpen(t, worker, rotated)
	_, err = decryptStorage(worker, "runtime", []byte("other-context"), payload)
	wantError(t, err, ErrOpen)
	_, err = decryptStorage(worker, "build", []byte("context"), payload)
	wantError(t, err, ErrOpen)
	_, err = next.Unlock(master, map[ports.SecretPurpose][]Ciphertext{"build": {oldKey}})
	wantError(t, err, ErrOpen)
	_, err = NewPublicKeyring(map[ports.SecretPurpose]string{"runtime": "bad-key"})
	wantError(t, err, ErrBinding)
	_, _, err = GenerateStorageKey("bad-key", "runtime")
	wantError(t, err, ErrBinding)
	_, err = next.Unlock(secretvalue.Value{}, nil)
	wantError(t, err, ErrBinding)
}

func assertOpen(t *testing.T, worker *StorageKeyring, payload Ciphertext) {
	t.Helper()
	value := checked(decryptStorage(worker, "runtime", []byte("context"), payload))
	defer value.Destroy()
	err := value.Reveal(func(raw []byte) error {
		if !bytes.Equal(raw, []byte("value")) {
			return ErrOpen
		}
		return nil
	})
	if err != nil {
		t.Fatal("old or new storage key could not open its payload")
	}
}

func TestDeliveryFenceAndProviderFailurePaths(t *testing.T) {
	s := testStore(t, "provider-cloudflare")
	ctx := t.Context()
	ref, scope := s.rows.promote.Version, s.tx.scope.Ref()
	value := secretvalue.New([]byte("provider value"))
	defer value.Destroy()
	checked(s.writer.StageInTx(ctx, s.tx, s.rows.intent.Plan.ID, ref.Purpose, value))
	checked(s.worker.PutVersionInTx(ctx, s.tx, s.rows.promote.Approval))
	key := ports.StepKey{OrganizationID: scope.OrganizationID, OperationID: ports.OperationID{10}, Step: 1, TrustGeneration: 1}
	step := ports.ApprovedStepRef{Key: key, Fence: ports.LeaseFence{Key: key, Token: 1, Attempt: 1, WorkDigest: work.Digest{1}}}
	agent := ports.AgentRef{11}
	// RFC 7748 X25519 base point is a valid recipient for testing the sealing path.
	public := [32]byte{9}
	s.rows.target = DeliveryGrant{
		Scope: scope, Agent: agent, Version: ref, Payload: s.rows.payload,
		Work: work.WorkKey{InstallationID: scope.InstallationID, OrganizationID: scope.OrganizationID,
			OperationID: work.ID(key.OperationID), Step: key.Step, TargetID: work.ID{12}},
		EnrollmentGeneration: 1, ApprovedKeyID: sha256.Sum256(public[:]), CurrentPublicKey: public,
	}
	encode := func(work.WorkKey, work.ID, work.Generation, work.Digest, work.ID, work.ID, string) ([]byte, error) {
		return []byte("test frame"), nil
	}
	_, err := NewDelivery(s.rows, s.worker.keys, nil)
	wantError(t, err, ErrBinding)
	deliver := checked(NewDelivery(s.rows, s.worker.keys, encode))
	if got := checked(deliver.SealForTarget(ctx, step, ref, agent)); got.KeyID != s.rows.target.ApprovedKeyID {
		t.Fatal("sealed to wrong recipient")
	}
	err = deliver.WithSealedTarget(ctx, step, ref, agent, func(ports.SealedValue) error { return errRows })
	wantError(t, err, ErrBinding)
	_, err = deliver.SealForTarget(ctx, step, ref, ports.AgentRef{13})
	wantError(t, err, ErrBinding)
	_, err = deliver.SealForTarget(ctx, ports.ApprovedStepRef{}, ref, agent)
	wantError(t, err, ErrBinding)
	s.rows.target.CurrentPublicKey[0]++
	_, err = deliver.SealForTarget(ctx, step, ref, agent)
	wantError(t, err, ErrBinding)
	action := ports.VerifiedProviderAction{Account: ports.ProviderAccountRef{15}, Step: step, Secret: ref}
	s.rows.provider = ProviderGrant{Action: action, Scope: scope, Payload: s.rows.payload}
	testProvider(t, deliver, action)
}

func testProvider(t *testing.T, deliver *Delivery, action ports.VerifiedProviderAction) {
	t.Helper()
	ctx := t.Context()
	err := deliver.WithProviderCredential(ctx, action, func(use ports.CredentialSink) error {
		if err := use(func([]byte) error { return nil }); err != nil {
			return err
		}
		wantError(t, use(func([]byte) error { return nil }), ErrSink)
		return nil
	})
	wantError(t, err, nil)
	err = deliver.WithProviderCredential(ctx, action, func(use ports.CredentialSink) error { return use(nil) })
	wantError(t, err, ErrSink)
	err = deliver.WithProviderCredential(ctx, action, func(use ports.CredentialSink) error {
		return use(func([]byte) error { panic("sink panic") })
	})
	wantError(t, err, ErrSink)
	action.Secret.Purpose = "runtime"
	err = deliver.WithProviderCredential(ctx, action, func(ports.CredentialSink) error { return nil })
	wantError(t, err, ErrBinding)
}

func TestFrameRejectsBadBoundsAndNonmatchingHeader(t *testing.T) {
	identity := checked(age.GenerateHybridIdentity())
	_, err := seal(identity.Recipient(), []byte("header"), nil)
	wantError(t, err, ErrSeal)
	_, err = open(identity, []byte("header"), nil)
	wantError(t, err, ErrOpen)
	payload := checked(seal(identity.Recipient(), []byte("header"), []byte("text")))
	_, err = open(identity, []byte("headex"), payload)
	wantError(t, err, ErrOpen)
	_, err = open(identity, []byte("header"), payload[:len(payload)-1])
	wantError(t, err, ErrOpen)
}

func wantError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("unexpected error class, expected %v", want)
	}
}

func TestStageForApprovedVersionUsesPublicRecipient(t *testing.T) {
	s := testStore(t, "runtime")
	value := secretvalue.New([]byte("fixture"))
	defer value.Destroy()
	intent := ports.SecretStageIntent{Plan: s.rows.intent.Plan, Stage: s.rows.intent.Value, Version: s.rows.promote.Version}
	first := checked(SealApprovedVersionStage(s.writer.keys, s.writer.mac, intent, value))
	retry := checked(SealApprovedVersionStage(s.writer.keys, s.writer.mac, intent, value))
	if first.MAC != retry.MAC || bytes.Equal(first.Payload.Data, retry.Payload.Data) {
		t.Fatal("same input must reuse the MAC with fresh ciphertext")
	}
	binding := versionContext(intent.Plan.Scope, intent.Version)
	opened := checked(decryptStorage(s.worker.keys, intent.Version.Purpose, binding, Ciphertext(first.Payload)))
	defer opened.Destroy()
	if err := opened.Reveal(func(data []byte) error {
		if !bytes.Equal(data, []byte("fixture")) {
			return ErrOpen
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := decryptStorage(s.writer.keys, intent.Version.Purpose, binding, Ciphertext(first.Payload)); !errors.Is(err, ErrOpen) {
		t.Fatalf("API recipient gained decryption access: %v", err)
	}
}
