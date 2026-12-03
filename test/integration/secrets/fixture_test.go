package secrets_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	cpsecrets "github.com/codename-dev/codename/internal/adapters/secrets"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

var errFixture = errors.New("fixture rejected action")

func id(n byte) work.ID {
	return work.ID{0: 1, 6: 0x40, 8: 0x80, 15: n}
}

type clock struct {
	ports.Clock
	now time.Time
}

func (c clock) Now() time.Time { return c.now }

type ids struct{ value byte }

func (i *ids) New() (ports.ID, error) {
	i.value++
	return id(i.value), nil
}

type transaction struct {
	ports.TenantTx
	ports.RLSSession
	scope ports.TenantScope
}

func (t transaction) Session() ports.RLSSession { return t }
func (t transaction) Scope() ports.TenantScope  { return t.scope }

type fixture struct {
	store    *cpsecrets.Store
	writer   *cpsecrets.Store
	delivery *cpsecrets.Delivery
	tx       transaction
	plan     ports.ChangePlan
	stage    cpsecrets.StageRecord
	approval ports.ApprovedValueRef
	ref      ports.SecretVersionRef
	payload  cpsecrets.Ciphertext
	consumed bool
	grant    cpsecrets.DeliveryGrant
	provider cpsecrets.ProviderGrant
	revoked  bool
}

func setup(t *testing.T, purpose ports.SecretPurpose) *fixture {
	t.Helper()
	masterRecipient, master, err := cpsecrets.GenerateMasterKey()
	if err != nil {
		t.Fatal("generate test master key")
	}
	defer master.Destroy()
	recipient, wrapped, err := cpsecrets.GenerateStorageKey(masterRecipient, purpose)
	if err != nil {
		t.Fatal("generate test storage key")
	}
	public := must(cpsecrets.NewPublicKeyring(map[ports.SecretPurpose]string{purpose: recipient}))
	if _, err := public.Unlock(master, map[ports.SecretPurpose][]cpsecrets.Ciphertext{"backup": {wrapped}}); err == nil {
		t.Fatal("opened the storage key for another purpose")
	}
	_, wrongMaster, err := cpsecrets.GenerateMasterKey()
	if err != nil {
		t.Fatal("generate alternate test master key")
	}
	defer wrongMaster.Destroy()
	wrappedKeys := map[ports.SecretPurpose][]cpsecrets.Ciphertext{purpose: {wrapped}}
	if _, err := public.Unlock(wrongMaster, wrappedKeys); err == nil {
		t.Fatal("opened the storage key with another master")
	}
	worker := must(public.Unlock(master, wrappedKeys))
	scope := model.ScopeRef{InstallationID: id(1), OrganizationID: id(2)}
	subject := must(model.NewSubject(model.SubjectID(id(3)), model.SubjectHuman))
	now := time.Now().UTC().Truncate(time.Microsecond)
	f := &fixture{
		tx: transaction{scope: must(model.NewTenantScope(subject, work.ScopeOrganization, scope))},
		plan: ports.ChangePlan{
			ID: ports.PlanRef(id(4)), Scope: scope, Subject: subject.ID(),
			ExpiresAt: now.Add(time.Minute), Phase: model.PlanPlanned,
		},
		approval: ports.ApprovedValueRef(id(5)),
		ref:      ports.SecretVersionRef{SecretID: id(6), VersionID: id(7), Purpose: purpose},
	}
	var random [32]byte
	rand.Read(random[:])
	mac := secretvalue.New(random[:])
	clear(random[:])
	t.Cleanup(mac.Destroy)
	sequence := &ids{value: 20}
	f.store = must(cpsecrets.NewStore(f, worker, sequence, clock{now: now}, mac))
	f.writer = must(cpsecrets.NewStore(f, public, sequence, clock{now: now}, mac))
	f.delivery = must(cpsecrets.NewDelivery(f, worker, encode))
	return f
}

func newNodeKey(t *testing.T) ([32]byte, secretvalue.Value) {
	t.Helper()
	key := must(ecdh.X25519().GenerateKey(rand.Reader))
	raw := key.Bytes()
	defer clear(raw)
	encoded := testAgeIdentity(raw)
	defer clear(encoded)
	value := secretvalue.New(encoded)
	t.Cleanup(value.Destroy)
	return [32]byte(key.PublicKey().Bytes()), value
}

// testAgeIdentity encodes a synthetic scalar as an age Bech32 identity.
func testAgeIdentity(raw []byte) []byte {
	const hrp = "age-secret-key-"
	const alphabet = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"
	var groups []byte
	var acc uint32
	var bits uint
	for _, b := range raw {
		acc = (acc << 8) | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			groups = append(groups, byte(acc>>bits)&31)
		}
	}
	groups = append(groups, byte(acc<<(5-bits))&31)
	defer clear(groups)
	poly := uint32(1)
	update := func(group byte) {
		top := poly >> 25
		poly = ((poly & 0x1ffffff) << 5) ^ uint32(group)
		for i, gen := range [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3} {
			poly ^= ((top >> i) & 1) * gen
		}
	}
	for _, b := range []byte(hrp) {
		update(b >> 5)
	}
	update(0)
	for _, b := range []byte(hrp) {
		update(b & 31)
	}
	encoded := []byte("AGE-SECRET-KEY-1")
	for _, group := range groups {
		update(group)
		encoded = append(encoded, alphabet[group])
	}
	for range 6 {
		update(0)
	}
	poly ^= 1
	for i := 5; i >= 0; i-- {
		encoded = append(encoded, alphabet[(poly>>uint(5*i))&31])
	}
	return encoded
}

func must[T any](value T, err error) T {
	if err != nil {
		panic("unexpected fixture setup failure")
	}
	return value
}

func encode(key work.WorkKey, agent work.ID, generation work.Generation, keyID work.Digest, secretID, versionID work.ID, purpose string) ([]byte, error) {
	return workcodec.Canonical(&agentv1.SecretDeliveryBinding{
		InstallationId: key.InstallationID.String(), OrgId: key.OrganizationID.String(),
		AgentId: agent.String(), EnrollmentGeneration: uint64(generation), DeliveryKeyId: keyID[:],
		SecretId: secretID.String(), SecretVersionId: versionID.String(), Purpose: purpose,
		OperationId: key.OperationID.String(), Step: uint32(key.Step), TargetId: key.TargetID.String(),
	})
}

func (f *fixture) StagePlan(_ context.Context, _ ports.TenantTx, ref ports.PlanRef, purpose ports.SecretPurpose) (ports.ChangePlan, error) {
	if ref != f.plan.ID || purpose != f.ref.Purpose {
		return ports.ChangePlan{}, errFixture
	}
	return f.plan, nil
}

func (f *fixture) InsertStage(_ context.Context, _ ports.TenantTx, record cpsecrets.StageRecord) error {
	f.stage = record
	return nil
}

func (f *fixture) LockApproved(_ context.Context, _ ports.TenantTx, ref ports.ApprovedValueRef) (cpsecrets.Promotion, error) {
	if f.consumed || ref != f.approval {
		return cpsecrets.Promotion{}, errFixture
	}
	return cpsecrets.Promotion{
		Approval: ref, Plan: f.plan.ID, Owner: f.plan.Subject, Stage: f.stage, Version: f.ref, Scope: f.plan.Scope,
	}, nil
}

func (f *fixture) Promote(_ context.Context, _ ports.TenantTx, _ cpsecrets.Promotion, payload cpsecrets.Ciphertext) error {
	f.consumed, f.payload = true, payload
	return nil
}

func (f *fixture) ListMetadata(context.Context, ports.TenantTx, ports.SecretFilter) (ports.SecretMetadataPage, error) {
	return ports.SecretMetadataPage{Versions: []ports.SecretVersionRef{f.ref}}, nil
}

func (f *fixture) WithTarget(_ context.Context, _ ports.ApprovedStepRef, _ ports.SecretVersionRef, _ ports.AgentRef, use func(cpsecrets.DeliveryGrant) error) error {
	if f.revoked {
		return errFixture
	}
	return use(f.grant)
}

func (f *fixture) WithProvider(_ context.Context, _ ports.VerifiedProviderAction, use func(cpsecrets.ProviderGrant) error) error {
	return use(f.provider)
}

func step(org work.ID) ports.ApprovedStepRef {
	key := ports.StepKey{OrganizationID: org, OperationID: ports.OperationID(id(8)), TrustGeneration: 1, Step: 3}
	return ports.ApprovedStepRef{Key: key, Fence: ports.LeaseFence{Key: key, Token: 1, Attempt: 1, WorkDigest: work.Digest{1}}}
}
