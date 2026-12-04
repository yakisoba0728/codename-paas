//go:build linux

package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/backup"
	local "github.com/codename-dev/codename/internal/cp/local/recovery"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type checkpointCommandStore struct {
	location recovery.CheckpointLocation
	audits   []string
	batch    recovery.CheckpointBatch
	saveErr  error
}

func (s *checkpointCommandStore) ReadCheckpointLocation(context.Context, work.ID) (recovery.CheckpointLocation, error) {
	return s.location, nil
}

func (*checkpointCommandStore) ReadCheckpointHead(context.Context, work.ID) (recovery.Head, error) {
	return recovery.Head{}, nil
}

func (s *checkpointCommandStore) SaveCheckpointLocation(_ context.Context, _ work.ID, location recovery.CheckpointLocation, previous uint64, fingerprint string) error {
	if s.saveErr != nil {
		return s.saveErr
	}
	if s.location.CredentialGeneration != previous {
		return recovery.ErrCheckpoint
	}
	s.location = location
	s.audits = append(s.audits, fingerprint)
	return nil
}

func (s *checkpointCommandStore) ReadCheckpointBatch(_ context.Context, _ work.ID, after uint64) (recovery.CheckpointBatch, error) {
	batch := s.batch
	batch.Entries = batch.Entries[after:]
	return batch, nil
}

type checkpointCommandEgress struct {
	objects map[string][]byte
	access  []string
}

func (f *checkpointCommandEgress) Do(_ context.Context, scope ports.ApprovedDestination, request ports.BoundedRequest) (ports.BoundedResponse, error) {
	url, err := scope.ResolveURL(request.URL)
	if err != nil {
		return ports.BoundedResponse{}, err
	}
	access, _, _ := strings.Cut(url.Query().Get("X-Amz-Credential"), "/")
	f.access = append(f.access, access)
	if access == "rejected" || (access == "read-only" && request.Method == http.MethodPut) {
		return ports.BoundedResponse{Status: http.StatusForbidden}, nil
	}
	switch {
	case url.Query().Get("list-type") == "2":
		return ports.BoundedResponse{Status: http.StatusOK, Body: []byte("<ListBucketResult><IsTruncated>false</IsTruncated><KeyCount>0</KeyCount></ListBucketResult>")}, nil
	case request.Method == http.MethodPut:
		if _, exists := f.objects[url.Path]; exists && access != "nonconditional" {
			return ports.BoundedResponse{Status: http.StatusPreconditionFailed}, nil
		}
		f.objects[url.Path] = bytes.Clone(request.Body)
	case request.Method == http.MethodDelete:
		delete(f.objects, url.Path)
		return ports.BoundedResponse{Status: http.StatusNoContent}, nil
	}
	return ports.BoundedResponse{Status: http.StatusOK, Body: bytes.Clone(f.objects[url.Path])}, nil
}

func TestFreshHostCheckpointSetNeedsGenerationDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires a non-root fixture UID")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(dir, "backup")
	backup := `{"endpoint":"https://s3.example.test","bucket":"database-backup","region":"us-east-1","access_key_id":"backup-id","secret_key":"backup-only"}`
	if err := os.WriteFile(backupPath, []byte(backup), 0o400); err != nil {
		t.Fatal(err)
	}
	org := work.ID{2}
	store := &checkpointCommandStore{location: recovery.CheckpointLocation{
		Organization: org, Endpoint: "https://s3.example.test", Bucket: "checkpoints", CredentialGeneration: 1,
	}}
	network := &checkpointCommandEgress{objects: map[string][]byte{}}
	command := checkpointCommand{backupFile: backupPath, organization: org.String(), endpoint: store.location.Endpoint, bucket: store.location.Bucket}
	localSet := checkpointLocal{Store: store, Installation: work.ID{1}, Path: filepath.Join(dir, "checkpoint-credential"),
		WorkerUID: os.Geteuid(), Egress: network}
	input := strings.NewReader(`{"region":"us-east-1","access_key_id":"restored-id","secret_key":"restored-only"}`)
	if err := localSet.set(t.Context(), command, input); err != nil {
		t.Fatalf("fresh host set failed after %d storage requests: %v", len(network.access), err)
	}
	if store.location.CredentialGeneration != 2 || len(network.access) == 0 {
		t.Fatal("fresh host did not verify and commit its next credential generation")
	}
	checkpointVerifyAndKey(t, localSet, command, network, "restored-id")
}

func TestCheckpointCredentialCommandVerifiesBeforeRotation(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires a non-root worker fixture UID")
	}
	dir := t.TempDir()
	// The credential directory must reject group and other writes regardless of umask.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(dir, "backup")
	backup := `{"endpoint":"https://s3.example.test","bucket":"database-backup","region":"us-east-1","access_key_id":"backup-id","secret_key":"backup-only"}`
	if err := os.WriteFile(backupPath, []byte(backup), 0o400); err != nil {
		t.Fatal(err)
	}
	store := &checkpointCommandStore{}
	network := &checkpointCommandEgress{objects: map[string][]byte{}}
	r := checkpointLocal{Store: store, Installation: work.ID{1}, Path: filepath.Join(dir, "checkpoints"),
		WorkerUID: os.Geteuid(), Egress: network}
	cmd := checkpointCommand{backupFile: backupPath, organization: work.ID{2}.String(), endpoint: "https://s3.example.test", bucket: "checkpoints"}
	apply := func(access, secret string) error {
		return r.set(t.Context(), cmd, strings.NewReader(`{"region":"us-east-1","access_key_id":"`+access+`","secret_key":"`+secret+`"}`))
	}
	if err := apply("first-key", "first-secret"); err != nil {
		t.Fatal(err)
	}
	verified := store.location.VerifiedAt
	for _, access := range []string{"rejected", "backup-id", "nonconditional"} {
		if err := apply(access, "replacement-secret"); err == nil || store.location.VerifiedAt != verified || len(store.audits) != 1 {
			t.Fatal("an unverified credential changed checkpoint configuration")
		}
	}
	store.saveErr = errors.New("database is unavailable")
	if err := apply("valid-key", "replacement-secret"); !errors.Is(err, store.saveErr) {
		t.Fatalf("credential rotation accepted an unsuccessful database update: %v", err)
	}
	store.saveErr = nil
	if store.location.VerifiedAt != verified || len(store.audits) != 1 {
		t.Fatal("an unsuccessful rotation changed the destination")
	}
	checkpointCheckInvalidPrior(t, r, apply)
	checkpointVerifyAndKey(t, r, cmd, network, "first-key")
	if err := apply("second-key", "second-secret"); err != nil {
		t.Fatal(err)
	}
	checkpointVerifyAndKey(t, r, cmd, network, "second-key")
	if len(store.audits) != 2 || len(store.audits[1]) != 16 {
		t.Fatal("credential rotation did not audit only a fingerprint")
	}
	checkpointExportWithoutCredential(t, r, store)
	if err := os.Remove(local.CheckpointCredentialPath(r.Path, store.location.CredentialGeneration)); err != nil {
		t.Fatal(err)
	}
	if err := r.verify(t.Context(), cmd, &bytes.Buffer{}); !errors.Is(err, local.ErrCheckpointCredential) {
		t.Fatal("fresh restore did not refuse to verify without its host credential")
	}
}

func checkpointCheckInvalidPrior(t *testing.T, r checkpointLocal, apply func(string, string) error) {
	t.Helper()
	path := local.CheckpointCredentialPath(r.Path, 1)
	if err := os.Chmod(path, 0o440); err != nil {
		t.Fatal(err)
	}
	if err := apply("valid-key", "replacement-secret"); !errors.Is(err, local.ErrCheckpointCredential) {
		t.Fatalf("rotation accepted an invalid previous file: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode() != 0o440 {
		t.Fatalf("rotation replaced the invalid previous file: %v", err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
}

func checkpointExportWithoutCredential(t *testing.T, r checkpointLocal, store *checkpointCommandStore) {
	t.Helper()
	key, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(signer)
	entry, err := recovery.SignCheckpoint(recovery.Head{}, r.Installation, 1, recovery.TrustAdvanced,
		recovery.SubjectRef("installation/"+r.Installation.String()), time.Now(), func(raw []byte) ([]byte, error) {
			return ed25519.Sign(signer, raw), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	store.batch = recovery.CheckpointBatch{Key: key, Entries: []recovery.Checkpoint{entry}}
	var exported bytes.Buffer
	if err := exportCheckpoints(t.Context(), store, r.Installation, &exported); err != nil ||
		!strings.Contains(exported.String(), "trust-advanced") ||
		strings.Contains(exported.String(), "second-secret") || strings.Contains(exported.String(), "second-key") {
		t.Fatal("export size or credential boundary differs from the checkpoint log")
	}
}

func checkpointVerifyAndKey(t *testing.T, r checkpointLocal, cmd checkpointCommand, network *checkpointCommandEgress, key string) {
	t.Helper()
	var output bytes.Buffer
	network.access = nil
	if err := r.verify(t.Context(), cmd, &output); err != nil {
		t.Fatal(err)
	}
	if len(network.access) == 0 || network.access[0] != key ||
		!strings.Contains(output.String(), "database=0 remote=0") || !strings.Contains(output.String(), "delete objects") {
		t.Fatal("verification did not use the expected current credential or report its authority")
	}
}

func TestForcedCheckpointMoveRequiresUnavailableSourceAndExplicitConfirmation(t *testing.T) {
	r := checkpointLocal{}
	source := new(backup.S3)
	for _, item := range []struct {
		options checkpointCommand
		source  *backup.S3
	}{
		{options: checkpointCommand{force: true, forcedConfirmation: forcedTransferConfirmation}, source: source},
		{options: checkpointCommand{force: true, forcedConfirmation: "wrong confirmation"}},
		{options: checkpointCommand{}},
	} {
		if _, _, err := r.configureForcedTransfer(item.options, item.source); !errors.Is(err, recovery.ErrCheckpoint) {
			t.Fatalf("unexpected forced move authorization: %v", err)
		}
	}
}

func TestForcedCheckpointMoveRecognizesReadOnlySource(t *testing.T) {
	uid := os.Geteuid()
	if uid == 0 {
		t.Skip("requires a non-root worker UID")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	location := recovery.CheckpointLocation{Organization: work.ID{2}, Endpoint: "https://s3.example.test",
		Bucket: "read-only-checkpoints", CredentialGeneration: 1}
	r := checkpointLocal{Installation: work.ID{1}, Path: filepath.Join(dir, "checkpoint"), WorkerUID: uid,
		Egress: &checkpointCommandEgress{objects: map[string][]byte{}}}
	credential, err := json.Marshal(checkpointCredentialFile{
		Installation: r.Installation, Organization: location.Organization, Endpoint: location.Endpoint, Bucket: location.Bucket,
		checkpointCredentials: checkpointCredentials{Region: "us-east-1", AccessKeyID: "read-only", SecretKey: "fixture"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := local.PrepareCheckpointDirectory(r.Path); err != nil {
		t.Fatal(err)
	}
	if err := r.createCheckpointCredential(location, credential); err != nil {
		t.Fatal(err)
	}
	source, closeSource, err := r.transferSource(t.Context(), location, false)
	if err != nil || source == nil {
		t.Fatalf("regular move could not read the old bucket: %v", err)
	}
	defer closeSource()
	if err := source.PutCheckpoint(t.Context(), 1, []byte("signed fixture")); !errors.Is(err, backup.ErrStorage) {
		t.Fatalf("read-only policy allowed a checkpoint write: %v", err)
	}
	forcedSource, closeForced, err := r.transferSource(t.Context(), location, true)
	if err != nil || forcedSource != nil {
		t.Fatalf("forced move did not recognize the source write failure: %v", err)
	}
	closeForced()
}
