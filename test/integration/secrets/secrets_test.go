package secrets_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	cpsecrets "github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/agent/secretfiles"
	policy "github.com/codename-dev/codename/internal/domain/secrets"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type canary struct {
	raw      []byte
	value    secretvalue.Value
	patterns [][]byte
}

func newCanary(t *testing.T) canary {
	t.Helper()
	raw := []byte("ir5-a-01-" + rand.Text())
	digest := sha256.Sum256(raw)
	c := canary{
		raw: raw, value: secretvalue.New(raw),
		patterns: [][]byte{raw, []byte(hex.EncodeToString(raw)), []byte(base64.StdEncoding.EncodeToString(raw)),
			digest[:], []byte(hex.EncodeToString(digest[:])), []byte(base64.StdEncoding.EncodeToString(digest[:]))},
	}
	t.Cleanup(c.value.Destroy)
	t.Cleanup(func() { clear(raw) })
	return c
}

func (c canary) clean(t *testing.T, surfaces ...any) {
	t.Helper()
	for _, surface := range surfaces {
		var log bytes.Buffer
		slog.New(slog.NewJSONHandler(&log, nil)).Info("canary probe", "surface", surface)
		rendered := [][]byte{log.Bytes(), []byte(fmt.Sprintf("%v %+v %#v", surface, surface, surface))}
		js, jsonErr := json.Marshal(surface)
		rendered = append(rendered, js, []byte(fmt.Sprint(jsonErr)))
		if marshaler, ok := surface.(interface{ MarshalYAML() (any, error) }); ok {
			yml, err := marshaler.MarshalYAML()
			rendered = append(rendered, []byte(fmt.Sprint(yml, err)))
		}
		if raw, ok := surface.([]byte); ok {
			rendered = append(rendered, raw)
		}
		if c.matches(rendered) {
			t.Fatalf("canary escaped through %T", surface)
		}
	}
}

func (c canary) matches(rendered [][]byte) bool {
	for _, output := range rendered {
		for _, pattern := range c.patterns {
			if bytes.Contains(output, pattern) {
				return true
			}
		}
	}
	return false
}

func (f *fixture) stageAndPromote(t *testing.T, c canary) {
	t.Helper()
	stage := must(f.writer.StageInTx(t.Context(), f.tx, f.plan.ID, f.ref.Purpose, c.value))
	if stage != f.stage.ID {
		t.Fatal("unexpected stage ID")
	}
	if _, err := f.writer.PutVersionInTx(t.Context(), f.tx, f.approval); err == nil {
		t.Fatal("API-only keys opened the stage")
	}
	if got := must(f.store.PutVersionInTx(t.Context(), f.tx, f.approval)); got != f.ref {
		t.Fatal("unexpected promoted version")
	}
	if _, err := f.store.PutVersionInTx(t.Context(), f.tx, f.approval); err == nil {
		t.Fatal("consumed stage promoted again")
	}
	metadata := must(f.writer.ListMetadata(t.Context(), f.tx, ports.SecretFilter{Purpose: f.ref.Purpose}))
	c.clean(t, c.value, f.stage, f.stage.Payload.Data, f.payload.Data, metadata)
}

func TestIR5A01StageBinding(t *testing.T) {
	c := newCanary(t)
	f := setup(t, "runtime")
	must(f.writer.StageInTx(t.Context(), f.tx, f.plan.ID, f.ref.Purpose, c.value))
	stage := f.stage
	must(f.writer.StageInTx(t.Context(), f.tx, f.plan.ID, f.ref.Purpose, c.value))
	if stage.RequestMAC() != f.stage.RequestMAC() || bytes.Equal(stage.Payload.Data, f.stage.Payload.Data) {
		t.Fatal("expected stable plan MAC and independently randomized envelopes")
	}
	f.stage.ID = ports.StagedValueRef(id(22))
	_, err := f.store.PutVersionInTx(t.Context(), f.tx, f.approval)
	requireError(t, err, cpsecrets.ErrOpen)
	f.stage = stage
	f.plan.Subject = model.SubjectID(id(10))
	_, err = f.store.PutVersionInTx(t.Context(), f.tx, f.approval)
	requireError(t, err, cpsecrets.ErrOpen)
	f.plan.Subject = f.tx.scope.Subject().ID()
	f.stage.ExpiresAt = f.plan.ExpiresAt.Add(-2 * time.Minute)
	_, err = f.store.PutVersionInTx(t.Context(), f.tx, f.approval)
	requireError(t, err, cpsecrets.ErrBinding)
	f.stage = stage
	f.stage.Plan = ports.PlanRef(id(11))
	_, err = f.store.PutVersionInTx(t.Context(), f.tx, f.approval)
	requireError(t, err, cpsecrets.ErrBinding)
	f.stage = stage
	f.ref.Purpose = "build"
	_, err = f.store.PutVersionInTx(t.Context(), f.tx, f.approval)
	requireError(t, err, cpsecrets.ErrOpen)
	f.ref.Purpose = "runtime"
	f.stage.Payload.Data = bytes.Clone(stage.Payload.Data)
	f.stage.Payload.Data[len(f.stage.Payload.Data)-1] ^= 1
	_, err = f.store.PutVersionInTx(t.Context(), f.tx, f.approval)
	requireError(t, err, cpsecrets.ErrOpen)
	c.clean(t, err)
}

func TestIR5A01NodeDelivery(t *testing.T) {
	f := setup(t, "runtime")
	c := newCanary(t)
	f.stageAndPromote(t, c)
	approved := step(f.plan.Scope.OrganizationID)
	local := secretfiles.Identity{InstallationID: f.plan.Scope.InstallationID, OrganizationID: f.plan.Scope.OrganizationID, AgentID: id(9), EnrollmentGeneration: 1}
	public, private := newNodeKey(t)
	agent := must(secretfiles.NewNode(local, public, private))
	f.grant = cpsecrets.DeliveryGrant{
		Work: work.WorkKey{InstallationID: local.InstallationID, OrganizationID: local.OrganizationID,
			OperationID: work.ID(approved.Key.OperationID), Step: approved.Key.Step, TargetID: id(10)},
		Scope: f.plan.Scope, Version: f.ref, Agent: ports.AgentRef(local.AgentID), Payload: f.payload,
		EnrollmentGeneration: 1, ApprovedKeyID: sha256.Sum256(public[:]), CurrentPublicKey: public,
	}
	volume := must(secretfiles.NewVolume("volume", ""))
	t.Cleanup(func() {
		if err := volume.Close(); err != nil {
			t.Fatal("close secret volume")
		}
	})
	sealed := must(f.delivery.SealForTarget(t.Context(), approved, f.ref, f.grant.Agent))
	binding := envelope(f.grant, sealed, false)
	entry := must(agent.DeliverVerified(t.Context(), binding, 1, volume, encode))
	name, path, ok := entry.FileEnv()
	if !ok || name != "TOKEN_FILE" || path != "/run/secrets/TOKEN" {
		t.Fatal("unexpected file environment")
	}
	root := must(os.OpenRoot(volume.Path()))
	t.Cleanup(func() { _ = root.Close() })
	checkFile(t, root, c)
	c.clean(t, sealed, sealed.Ciphertext, binding, entry, agent)

	otherPublic, otherPrivate := newNodeKey(t)
	oldFile := must(root.Open("TOKEN"))
	t.Cleanup(func() { _ = oldFile.Close() })
	oldInfo := must(oldFile.Stat())
	testRejectedBindings(t, f, agent, volume, sealed, otherPublic, otherPrivate, c)
	if !os.SameFile(oldInfo, must(root.Stat("TOKEN"))) {
		t.Fatal("failed deliveries replaced the secret file")
	}
	testRotation(t, f, agent, volume, approved, sealed, otherPublic, otherPrivate, c)
	if os.SameFile(oldInfo, must(root.Stat("TOKEN"))) {
		t.Fatal("replacement reused the live secret inode")
	}
	if err := volume.Close(); err != nil {
		t.Fatal("close secret volume")
	}
	if _, err := os.Stat(volume.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("secret volume remained after cleanup")
	}
}

func testRejectedBindings(t *testing.T, f *fixture, agent *secretfiles.Node, volume *secretfiles.Volume, sealed ports.SealedValue, otherPublic [32]byte, otherPrivate secretvalue.Value, c canary) {
	t.Helper()
	for label, mutate := range map[string]func(*cpsecrets.DeliveryGrant){
		"installation": func(g *cpsecrets.DeliveryGrant) { g.Work.InstallationID = id(40) },
		"tenant":       func(g *cpsecrets.DeliveryGrant) { g.Work.OrganizationID = id(40) },
		"operation":    func(g *cpsecrets.DeliveryGrant) { g.Work.OperationID = id(40) },
		"step":         func(g *cpsecrets.DeliveryGrant) { g.Work.Step++ },
		"target":       func(g *cpsecrets.DeliveryGrant) { g.Work.TargetID = id(40) },
		"agent":        func(g *cpsecrets.DeliveryGrant) { g.Agent = ports.AgentRef(id(40)) },
		"secret":       func(g *cpsecrets.DeliveryGrant) { g.Version.SecretID = id(40) },
		"version":      func(g *cpsecrets.DeliveryGrant) { g.Version.VersionID = id(40) },
		"purpose":      func(g *cpsecrets.DeliveryGrant) { g.Version.Purpose = "build" },
	} {
		t.Run(label, func(t *testing.T) {
			bad := f.grant
			mutate(&bad)
			_, err := agent.DeliverVerified(t.Context(), envelope(bad, sealed, false), 1, volume, encode)
			requireError(t, err, secretfiles.ErrDelivery)
			c.clean(t, err)
		})
	}

	local := secretfiles.Identity{InstallationID: f.plan.Scope.InstallationID, OrganizationID: f.plan.Scope.OrganizationID, AgentID: work.ID(f.grant.Agent), EnrollmentGeneration: 1}
	other := must(secretfiles.NewNode(local, otherPublic, otherPrivate))
	sealed.KeyID = sha256.Sum256(otherPublic[:])
	_, err := other.DeliverVerified(t.Context(), envelope(f.grant, sealed, false), 1, volume, encode)
	requireError(t, err, secretfiles.ErrDelivery)
	c.clean(t, err)
}

func testRotation(t *testing.T, f *fixture, agent *secretfiles.Node, volume *secretfiles.Volume, approved ports.ApprovedStepRef, sealed ports.SealedValue, nextPublic [32]byte, nextPrivate secretvalue.Value, c canary) {
	t.Helper()
	f.grant.CurrentPublicKey = nextPublic
	sign := func(ports.SealedValue) error {
		t.Error("stale or revoked key reached signing")
		return nil
	}
	requireError(t, f.delivery.WithSealedTarget(t.Context(), approved, f.ref, f.grant.Agent, sign), cpsecrets.ErrBinding)
	requireError(t, f.delivery.WithSealedTarget(t.Context(), approved, f.ref, ports.AgentRef(id(49)), sign), cpsecrets.ErrBinding)
	if err := agent.ReplaceKey(sealed.KeyID, 2, nextPublic, nextPrivate); err != nil {
		t.Fatal("could not activate next node key")
	}
	requireError(t, agent.ReplaceKey(sealed.KeyID, 2, nextPublic, nextPrivate), secretfiles.ErrDelivery)
	_, err := agent.DeliverVerified(t.Context(), envelope(f.grant, sealed, false), 1, volume, encode)
	requireError(t, err, secretfiles.ErrDelivery)

	f.grant.ApprovedKeyID = sha256.Sum256(nextPublic[:])
	f.grant.EnrollmentGeneration = 2
	approved.Fence.Attempt++
	next := must(f.delivery.SealForTarget(t.Context(), approved, f.ref, f.grant.Agent))
	entry := must(agent.DeliverVerified(t.Context(), envelope(f.grant, next, true), 2, volume, encode))
	if _, _, ok := entry.FileEnv(); ok {
		t.Fatal("compat also populated _FILE")
	}
	root := must(os.OpenRoot(volume.Path()))
	defer func() { _ = root.Close() }()
	checkFile(t, root, c)
	var retained secretvalue.Value
	if err := entry.WithCompatEnv(root, func(key string, value secretvalue.Value) error {
		retained = value
		c.clean(t, value)
		return value.Reveal(func(raw []byte) error {
			if key != "TOKEN" || !bytes.Equal(raw, c.raw) {
				return errFixture
			}
			return nil
		})
	}); err != nil {
		t.Fatal("compat value did not reach the entrypoint")
	}
	requireError(t, retained.Reveal(func([]byte) error { return nil }), secretvalue.ErrUnavailable)
	err = entry.WithCompatEnv(root, func(_ string, value secretvalue.Value) error {
		return value.Reveal(func(raw []byte) error { panic(string(raw)) })
	})
	requireError(t, err, secretfiles.ErrCompat)
	c.clean(t, err)

	f.revoked = true
	requireError(t, f.delivery.WithSealedTarget(t.Context(), approved, f.ref, f.grant.Agent, sign), cpsecrets.ErrBinding)
	agent.Revoke()
	_, err = agent.DeliverVerified(t.Context(), envelope(f.grant, next, true), 2, volume, encode)
	requireError(t, err, secretfiles.ErrDelivery)
}

func envelope(g cpsecrets.DeliveryGrant, sealed ports.SealedValue, compat bool) runtime.VerifiedEnvelope {
	action := must(secretfiles.NewAction(work.ResourceRef{ID: id(30), Generation: 1, Fence: 1}, "TOKEN", "volume",
		compat, sealed.KeyID, g.Version.SecretID, g.Version.VersionID, string(g.Version.Purpose), sealed.Ciphertext))
	target := work.TargetRef{Kind: work.RuntimeDocker, AgentID: work.ID(g.Agent), TargetID: g.Work.TargetID}
	return must(runtime.BindVerifiedEnvelope(g.Work, target, action, work.Digest{1}))
}

func checkFile(t *testing.T, root *os.Root, c canary) {
	t.Helper()
	file := must(root.Open("TOKEN"))
	defer func() { _ = file.Close() }()
	info := must(file.Stat())
	raw := must(root.ReadFile("TOKEN"))
	defer clear(raw)
	entries := must(root.Open("."))
	defer func() { _ = entries.Close() }()
	names := must(entries.Readdirnames(-1))
	if info.Mode().Perm() != 0o600 || !bytes.Equal(raw, c.raw) || len(names) != 1 || names[0] != "TOKEN" {
		t.Fatal("unexpected secret file contents, permissions or temporary files")
	}
}

func TestIR5A01ProviderCredential(t *testing.T) {
	f := setup(t, "provider-cloudflare")
	c := newCanary(t)
	f.stageAndPromote(t, c)
	action := ports.VerifiedProviderAction{Step: step(f.plan.Scope.OrganizationID), Account: ports.ProviderAccountRef(id(11)), Secret: f.ref}
	f.provider = cpsecrets.ProviderGrant{Action: action, Scope: f.plan.Scope, Payload: f.payload}
	var retained ports.CredentialSink
	if err := f.delivery.WithProviderCredential(t.Context(), action, func(use ports.CredentialSink) error {
		retained = use
		return use(func(raw []byte) error {
			if !bytes.Equal(raw, c.raw) {
				return errFixture
			}
			return nil
		})
	}); err != nil {
		t.Fatal("approved provider did not receive the correct credential")
	}
	requireError(t, retained(func([]byte) error { t.Error("expired sink revealed value"); return nil }), cpsecrets.ErrSink)
	for _, fail := range []func([]byte) error{
		func(raw []byte) error { return errors.New(string(raw)) },
		func(raw []byte) error { panic(string(raw)) },
	} {
		err := f.delivery.WithProviderCredential(t.Context(), action, func(use ports.CredentialSink) error { return use(fail) })
		requireError(t, err, cpsecrets.ErrSink)
		c.clean(t, err)
	}
	action.Account = ports.ProviderAccountRef(id(12))
	requireError(t, f.delivery.WithProviderCredential(t.Context(), action, func(ports.CredentialSink) error {
		t.Error("wrong account received the credential")
		return nil
	}), cpsecrets.ErrSink)
}

func TestDeliveryMode(t *testing.T) {
	if got := must(policy.DeliveryMode("TOKEN", "", false)); got != policy.Compat {
		t.Fatal("unexpected user secret default")
	}
	if got := must(policy.DeliveryMode("TOKEN", "", true)); got != policy.File {
		t.Fatal("unexpected platform secret default")
	}
	_, err := policy.DeliveryMode("TOKEN", policy.Compat, true)
	requireError(t, err, policy.ErrPolicy)
	_, err = secretfiles.NewEntry("../TOKEN", false)
	requireError(t, err, secretfiles.ErrDelivery)
}

func requireError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("unexpected error class: wanted %s", want)
	}
}
