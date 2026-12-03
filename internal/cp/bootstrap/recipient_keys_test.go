//go:build unix

package bootstrap

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	secretpolicy "github.com/codename-dev/codename/internal/domain/secrets"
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

func TestRecipientMonitorAuditsEachStateChangeOnce(t *testing.T) {
	public, private, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	defer private.Destroy()
	keyID, err := secrets.StorageKeyID(public)
	requireKeyTest(t, err)
	recipients := make(map[ports.SecretPurpose]string)
	for _, purpose := range secretpolicy.Purposes() {
		recipients[purpose] = public
	}
	keys, err := secrets.NewPublicKeyring(recipients)
	requireKeyTest(t, err)
	for _, missing := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var readable atomic.Bool
			readable.Store(!missing)
			var runtime atomic.Pointer[ports.SecretKeyIDs]
			runtime.Store(&ports.SecretKeyIDs{Active: keyID})
			agreement := recipientAgreement{clock: clock.Real{},
				read: func() (*secrets.StorageKeyring, error) {
					if !readable.Load() {
						return nil, errSecretKeyConfiguration
					}
					return keys, nil
				},
				worker: func(context.Context, map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
					ids := make(map[ports.SecretPurpose]ports.SecretKeyIDs)
					for purpose := range recipients {
						ids[purpose] = ports.SecretKeyIDs{Active: keyID}
					}
					ids["runtime"] = *runtime.Load()
					return ids, nil
				},
			}
			var mu sync.Mutex
			reports := make(map[ports.SecretPurpose][]recipientState)
			go agreement.monitor(ctx, func(_ context.Context, purpose ports.SecretPurpose, state recipientState) error {
				mu.Lock()
				defer mu.Unlock()
				reports[purpose] = append(reports[purpose], state)
				return nil
			})
			// Each step lands between two monitor checks, which repeat the same states in between.
			time.Sleep(2*time.Minute + time.Second)
			readable.Store(true)
			time.Sleep(time.Minute)
			runtime.Store(&ports.SecretKeyIDs{Active: "next", Retired: []string{keyID}})
			time.Sleep(2 * time.Minute)
			cancel()
			synctest.Wait()
			checkMonitorReports(t, reports, missing)
		})
	}
}

// checkMonitorReports expects one row per state change: a missing file is
// reported for every purpose and then its recovery, and runtime's retirement.
func checkMonitorReports(t *testing.T, reports map[ports.SecretPurpose][]recipientState, missing bool) {
	t.Helper()
	for _, purpose := range secretpolicy.Purposes() {
		var want []recipientState
		if missing {
			want = []recipientState{recipientInvalid, recipientActive}
		}
		if purpose == "runtime" {
			want = append(want, recipientRetired)
		}
		if !slices.Equal(reports[purpose], want) {
			t.Fatalf("missing file %v: %s reported %v, want %v", missing, purpose, reports[purpose], want)
		}
	}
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
	_, err = worker.reload(t.Context())
	requireKeyTest(t, err)
	clock := &recipientTestClock{now: time.Now()}
	agreement := recipientAgreement{clock: clock, read: func() (*secrets.StorageKeyring, error) { return readPublicRecipients(publicPath, false) }, worker: func(ctx context.Context, _ map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		return worker.ids(ctx)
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
	ids, err := worker.reload(t.Context())
	if _, kept := ids[purpose]; err != nil || kept || worker.current.Load().KeyIDs()[purpose].Active != "" {
		t.Fatalf("worker kept a purpose whose retired key was dropped: %v", err)
	}
	clock.now = clock.now.Add(time.Minute)
	assertRecipient(t, &agreement, purpose, recipientMismatch, errcode.PLATFORM002)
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
	if reported == nil || len(reported) != 0 {
		t.Fatal("API reported key IDs that it does not seal with")
	}
	reloads := &workerSecretKeys{}
	_, err = reloads.reload(t.Context())
	requireKeyTest(t, err)
	old.State = secrets.StorageKeyRetired
	writeKeyTest(t, listPath, marshalManifestTest(t, old, next), 0o400)
	if ids, err := reloads.reload(t.Context()); err != nil || ids["registry-pull"].Active != "" || reloads.current.Load().KeyIDs()["registry-pull"].Active != "" {
		t.Fatalf("worker reload accepted a cleared compromised mark: %v", err)
	}
	if classifyRecipient(next.KeyID, ids, false) != recipientActive {
		t.Fatal("API did not distinguish the compromised recipient from the active recipient")
	}
	ids.Compromised = nil
	if classifyRecipient(old.KeyID, ids, false) != recipientRetired {
		t.Fatal("ordinary retired recipients must still seal with a warning")
	}
}

// adoptionWorker stands in for the worker's key read: it keeps the key IDs that
// the last API comparison sent and confirms an active key that matches them.
type adoptionWorker struct {
	ids      map[ports.SecretPurpose]ports.SecretKeyIDs
	reported map[ports.SecretPurpose]string
}

func (w *adoptionWorker) read(context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
	confirmed := maps.Clone(w.ids)
	for purpose, id := range confirmed {
		id.APIConfirmed = id.Active != "" && w.reported[purpose] == id.Active
		confirmed[purpose] = id
	}
	return confirmed, nil
}

func TestCompromisedConfirmWaitsForAPIAdoption(t *testing.T) {
	const purpose ports.SecretPurpose = "registry-pull"
	oldPublic, oldPrivate, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	oldPrivate.Destroy()
	newPublic, newPrivate, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	newPrivate.Destroy()
	oldID, err := secrets.StorageKeyID(oldPublic)
	requireKeyTest(t, err)
	newID, err := secrets.StorageKeyID(newPublic)
	requireKeyTest(t, err)
	published := oldPublic
	worker := &adoptionWorker{ids: map[ports.SecretPurpose]ports.SecretKeyIDs{purpose: {Active: oldID}}}
	var fail error
	var cancelCall context.CancelFunc
	clk := &recipientTestClock{now: time.Now()}
	agreement := &recipientAgreement{clock: clk,
		read: func() (*secrets.StorageKeyring, error) {
			return secrets.NewPublicKeyring(map[ports.SecretPurpose]string{purpose: published})
		},
		worker: func(_ context.Context, apiKeyIDs map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
			// The worker has read the request before the API sees the outcome.
			worker.reported = apiKeyIDs
			if cancelCall != nil {
				cancelCall()
			}
			if fail != nil {
				return nil, fail
			}
			return worker.ids, nil
		}}
	compare := func(ctx context.Context) {
		clk.now = clk.now.Add(recipientCheckInterval)
		agreement.current(ctx, false)
	}
	confirmed := func() bool {
		read := checkCompromisedTransition(worker.read, purpose, oldID, true, true)
		return confirmSecretKey(t.Context(), read, purpose, newID, oldID) == nil
	}
	compare(t.Context())
	compare(t.Context())
	worker.ids = map[ports.SecretPurpose]ports.SecretKeyIDs{purpose: {Active: newID, Retired: []string{oldID}, Compromised: []string{oldID}}}
	published = newPublic

	fail = cpipc.ErrUnavailable
	compare(t.Context())
	fail = nil
	if confirmed() {
		t.Fatal("confirmed after a comparison whose response the API lost")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancelCall = cancel
	compare(ctx)
	cancelCall = nil
	if confirmed() {
		t.Fatal("confirmed after a cancelled comparison")
	}
	compare(t.Context())
	if confirmed() {
		t.Fatal("confirmed in the comparison that adopted the new key, before the API used it")
	}
	keys, state, err := agreement.forPurpose(t.Context(), purpose)
	if err != nil || state != recipientActive || keys.ActiveKeyIDs()[purpose] != newID {
		t.Fatalf("API did not adopt the new key: %s, %v", state, err)
	}
	compare(t.Context())
	if !confirmed() {
		t.Fatal("confirmation failed after the API reported the adopted key")
	}
}
