//go:build unix

package bootstrap

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type recipientTestClock struct {
	clock.Real
	now time.Time
}

func (c *recipientTestClock) Now() time.Time { return c.now }

func TestRecipientAgreementDeniesOnlyAffectedPurpose(t *testing.T) {
	public, private, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	defer private.Destroy()
	keyID, err := secrets.StorageKeyID(public)
	requireKeyTest(t, err)
	keys, err := secrets.NewPublicKeyring(map[ports.SecretPurpose]string{"runtime": public, "backup": public})
	requireKeyTest(t, err)
	clock := &recipientTestClock{now: time.Now()}
	var workerErr error
	queries := 0
	agreement := recipientAgreement{clock: clock,
		read: func() (*secrets.StorageKeyring, error) { return keys, nil },
		worker: func(context.Context, map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
			queries++
			return map[ports.SecretPurpose]ports.SecretKeyIDs{"runtime": {Active: keyID}, "backup": {Active: "different"}}, workerErr
		},
	}
	assertRecipient(t, &agreement, "runtime", recipientActive, nil)
	assertRecipient(t, &agreement, "backup", recipientMismatch, errcode.PLATFORM002)
	workerErr = cpipc.ErrUnavailable
	clock.now = clock.now.Add(time.Minute - time.Nanosecond)
	assertRecipient(t, &agreement, "runtime", recipientActive, nil)
	if queries != 1 {
		t.Fatalf("worker queried %d times before expiry", queries)
	}
	clock.now = clock.now.Add(time.Nanosecond)
	assertRecipient(t, &agreement, "runtime", recipientUnavailable, errcode.PLATFORM002)
	if queries != 2 {
		t.Fatalf("worker queried %d times after expiry", queries)
	}
	workerErr = nil
	assertRecipient(t, &agreement, "runtime", recipientActive, nil)
	if queries != 3 {
		t.Fatalf("worker queried %d times after recovery", queries)
	}
}

func TestRecipientMonitorReportsWithoutAWrite(t *testing.T) {
	public, private, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	defer private.Destroy()
	keyID, err := secrets.StorageKeyID(public)
	requireKeyTest(t, err)
	keys, err := secrets.NewPublicKeyring(map[ports.SecretPurpose]string{"runtime": public})
	requireKeyTest(t, err)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var remote atomic.Pointer[ports.SecretKeyIDs]
		remote.Store(&ports.SecretKeyIDs{Active: keyID})
		agreement := recipientAgreement{clock: clock.Real{},
			read: func() (*secrets.StorageKeyring, error) { return keys, nil },
			worker: func(context.Context, map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
				return map[ports.SecretPurpose]ports.SecretKeyIDs{"runtime": *remote.Load()}, nil
			},
		}
		reports := make(chan recipientState, 4)
		go agreement.monitor(ctx, func(_ context.Context, _ ports.SecretPurpose, state recipientState) error {
			reports <- state
			return nil
		})
		synctest.Wait()
		remote.Store(&ports.SecretKeyIDs{Active: "next", Retired: []string{keyID}})
		time.Sleep(time.Minute)
		synctest.Wait()
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if count := len(reports); count != 1 || <-reports != recipientRetired {
			t.Fatalf("expected one retired-key warning, got %d reports", count)
		}
	})
}

func TestRecipientRotationConfirmsWorkerBeforePublishing(t *testing.T) {
	dir := t.TempDir()
	masterPath, listPath, publicPath := filepath.Join(dir, "master"), filepath.Join(dir, "keys"), filepath.Join(dir, "recipients")
	t.Setenv(secretMasterFile, masterPath)
	t.Setenv(wrappedKeysFile, listPath)
	masterPublic, master, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	defer master.Destroy()
	requireKeyTest(t, master.Reveal(func(raw []byte) error { return os.WriteFile(masterPath, raw, 0o400) }))
	const purpose ports.SecretPurpose = "registry-pull"
	oldPublic, oldKey := rotationKeyTest(t, masterPublic, purpose)
	nextPublic, nextKey := rotationKeyTest(t, masterPublic, purpose)
	writeKeyTest(t, listPath, marshalManifestTest(t, oldKey), 0o400)
	publish := func(key string) {
		next := publicPath + ".next"
		writeKeyTest(t, next, marshalKeyTest(t, map[ports.SecretPurpose]string{purpose: key}), 0o400)
		requireKeyTest(t, os.Rename(next, publicPath))
	}
	publish(oldPublic)
	worker := &workerSecretKeys{}
	clock := &recipientTestClock{now: time.Now()}
	agreement := recipientAgreement{clock: clock, read: func() (*secrets.StorageKeyring, error) { return readPublicRecipients(publicPath, false) }, worker: func(ctx context.Context, _ map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		return worker.reload(ctx)
	}}
	assertRecipient(t, &agreement, purpose, recipientActive, nil)
	if err := confirmSecretKey(t.Context(), worker.reload, purpose, nextKey.KeyID, oldKey.KeyID); !errors.Is(err, cpipc.ErrDenied) {
		t.Fatal("rotation confirmation succeeded before worker reload")
	}

	publish(nextPublic)
	clock.now = clock.now.Add(time.Minute)
	assertRecipient(t, &agreement, purpose, recipientMismatch, errcode.PLATFORM002)
	publish(oldPublic)

	oldKey.State = secrets.StorageKeyRetired
	staged := listPath + ".next"
	writeKeyTest(t, staged, marshalManifestTest(t, oldKey, nextKey), 0o400)
	requireKeyTest(t, os.Rename(staged, listPath))
	requireKeyTest(t, confirmSecretKey(t.Context(), worker.reload, purpose, nextKey.KeyID, oldKey.KeyID))
	clock.now = clock.now.Add(time.Minute)
	assertRecipient(t, &agreement, purpose, recipientRetired, nil)
	confirmed := worker.current.Load().KeyIDs()[purpose]
	if confirmed.Active != nextKey.KeyID || !slices.Equal(confirmed.Retired, []string{oldKey.KeyID}) {
		t.Fatal("worker did not atomically adopt the new active key and retain the old one")
	}
	publish(nextPublic)
	clock.now = clock.now.Add(time.Minute)
	assertRecipient(t, &agreement, purpose, recipientActive, nil)
	writeKeyTest(t, listPath, marshalManifestTest(t, nextKey), 0o400)
	if _, err := worker.reload(t.Context()); err == nil || worker.current.Load() == nil {
		t.Fatal("worker acknowledged a dropped retired key or discarded the last readable keyring")
	}
}

func rotationKeyTest(t *testing.T, master string, purpose ports.SecretPurpose) (string, secrets.WrappedStorageKey) {
	t.Helper()
	public, wrapped, err := secrets.GenerateStorageKey(master, purpose)
	requireKeyTest(t, err)
	id, err := secrets.StorageKeyID(public)
	requireKeyTest(t, err)
	return public, secrets.WrappedStorageKey{Purpose: purpose, KeyID: id, Wrapped: wrapped, State: secrets.StorageKeyActive}
}

func assertRecipient(t *testing.T, agreement *recipientAgreement, purpose ports.SecretPurpose, want recipientState, wantErr error) {
	t.Helper()
	keys, state, err := agreement.forPurpose(t.Context(), purpose)
	if state != want || !errors.Is(err, wantErr) || (keys == nil) != (wantErr != nil) {
		t.Fatalf("%s key decision = %s, %v; want %s, %v", purpose, state, err, want, wantErr)
	}
}

func TestRecipientAgreementDoesNotReuseCancelledOrInvalidResults(t *testing.T) {
	public, private, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	private.Destroy()
	ring, err := secrets.NewPublicKeyring(map[ports.SecretPurpose]string{"runtime": public})
	requireKeyTest(t, err)
	clk := &recipientTestClock{now: time.Now()}
	agreement := &recipientAgreement{clock: clk, changed: make(chan struct{}, 1),
		read: func() (*secrets.StorageKeyring, error) { return ring, nil },
		worker: func(context.Context, map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
			return map[ports.SecretPurpose]ports.SecretKeyIDs{"runtime": {Active: ring.ActiveKeyIDs()["runtime"]}}, nil
		}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	agreement.current(ctx, true)
	if !agreement.expires.IsZero() {
		t.Fatal("cancelled check set a cache lifetime")
	}
	assertRecipient(t, agreement, "runtime", recipientActive, nil)
	select {
	case <-agreement.changed:
	default:
		t.Fatal("write-side refresh did not notify monitor")
	}
	clk.now = clk.now.Add(recipientCheckInterval)
	agreement.read = func() (*secrets.StorageKeyring, error) { return nil, errSecretKeyConfiguration }
	assertRecipient(t, agreement, "runtime", recipientInvalid, errcode.PLATFORM002)
	agreement.read = func() (*secrets.StorageKeyring, error) { return ring, nil }
	assertRecipient(t, agreement, "runtime", recipientActive, nil)
}

func TestMalformedRecipientDeniesOnlyItsPurpose(t *testing.T) {
	public, private, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	private.Destroy()
	id, err := secrets.StorageKeyID(public)
	requireKeyTest(t, err)
	path := filepath.Join(t.TempDir(), "recipients")
	writeKeyTest(t, path, marshalKeyTest(t, map[string]any{"runtime": public, "backup": 17}), 0o400)
	agreement := &recipientAgreement{clock: clock.Real{}, read: func() (*secrets.StorageKeyring, error) {
		return readPublicRecipients(path, true)
	}, worker: func(context.Context, map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		return map[ports.SecretPurpose]ports.SecretKeyIDs{"runtime": {Active: id}, "backup": {Active: "backup"}}, nil
	}}
	assertRecipient(t, agreement, "runtime", recipientActive, nil)
	assertRecipient(t, agreement, "backup", recipientInvalid, errcode.PLATFORM002)
}

func TestCompromisedManifestRemainsReadable(t *testing.T) {
	dir := t.TempDir()
	masterPath, listPath := filepath.Join(dir, "master"), filepath.Join(dir, "keys")
	t.Setenv(secretMasterFile, masterPath)
	t.Setenv(wrappedKeysFile, listPath)
	masterPublic, master, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	defer master.Destroy()
	requireKeyTest(t, master.Reveal(func(raw []byte) error { return os.WriteFile(masterPath, raw, 0o400) }))
	oldPublic, old := rotationKeyTest(t, masterPublic, "registry-pull")
	old.State = secrets.StorageKeyCompromised
	_, next := rotationKeyTest(t, masterPublic, "registry-pull")
	writeKeyTest(t, listPath, marshalManifestTest(t, old, next), 0o400)
	worker, err := readWorkerSecretKeys()
	requireKeyTest(t, err)
	ids := worker.KeyIDs()["registry-pull"]
	if !slices.Contains(ids.Retired, old.KeyID) || !slices.Equal(ids.Compromised, []string{old.KeyID}) {
		t.Fatal("worker did not retain the compromised key and its status")
	}
	ring, err := secrets.NewPublicKeyring(map[ports.SecretPurpose]string{"registry-pull": oldPublic})
	requireKeyTest(t, err)
	var reported map[ports.SecretPurpose]string
	agreement := &recipientAgreement{clock: clock.Real{}, read: func() (*secrets.StorageKeyring, error) { return ring, nil },
		worker: func(_ context.Context, apiKeyIDs map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
			reported = apiKeyIDs
			return worker.KeyIDs(), nil
		}}
	assertRecipient(t, agreement, "registry-pull", recipientCompromised, errcode.PLATFORM002)
	if reported["registry-pull"] != old.KeyID {
		t.Fatal("API did not report its active key IDs to the worker")
	}
	reloads := &workerSecretKeys{}
	_, err = reloads.reload(t.Context())
	requireKeyTest(t, err)
	old.State = secrets.StorageKeyRetired
	writeKeyTest(t, listPath, marshalManifestTest(t, old, next), 0o400)
	if _, err := reloads.reload(t.Context()); err == nil {
		t.Fatal("worker reload cleared a compromised mark")
	}
	if classifyRecipient(next.KeyID, ids, false) != recipientActive {
		t.Fatal("API did not distinguish the compromised recipient from the active recipient")
	}
	ids.Compromised = nil
	if classifyRecipient(old.KeyID, ids, false) != recipientRetired {
		t.Fatal("ordinary retired recipients must still seal with a warning")
	}
}
