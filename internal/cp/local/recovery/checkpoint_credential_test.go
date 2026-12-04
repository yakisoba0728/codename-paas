//go:build linux

package recovery

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/platform/validate"
)

func TestCheckpointCredentialRotationAndPermission(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "checkpoint-credential")
	uid := os.Geteuid()
	if uid == 0 {
		t.Skip("requires a non-root worker fixture UID")
	}
	set := func(value string, verify func() error) error {
		return ReplaceCheckpointCredential(path, uid, []byte(value), verify)
	}
	expect := func(value string) {
		t.Helper()
		got, err := ReadCheckpointCredential(path, uid)
		if err != nil || string(got) != value {
			t.Fatal("worker read an unexpected checkpoint credential")
		}
	}
	ok := func() error { return nil }
	if _, err := ReadCheckpointCredential(path, uid); !errors.Is(err, ErrCheckpointCredential) || !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a new host must report a missing credential")
	}
	if err := set("original", ok); err != nil {
		t.Fatal(err)
	}
	rejected := errors.New("replacement failed verification")
	if err := set("rejected", func() error {
		expect("original")
		assertStagedCredential(t, filepath.Dir(path))
		return rejected
	}); !errors.Is(err, rejected) {
		t.Fatalf("invalid replacement was not refused: %v", err)
	}
	expect("original")
	if err := set("replacement", ok); err != nil {
		t.Fatal(err)
	}
	expect("replacement")
	if _, err := ReadCheckpointCredential(path, uid+1); !errors.Is(err, ErrCheckpointCredential) {
		t.Fatal("a different role read the worker credential")
	}
	if err := os.Chmod(path, 0o440); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCheckpointCredential(path, uid); !errors.Is(err, ErrCheckpointCredential) {
		t.Fatal("credential with group read permission was accepted")
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(path), "other")
	if err := os.Symlink(filepath.Base(path), link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCheckpointCredential(link, uid); !errors.Is(err, ErrCheckpointCredential) {
		t.Fatal("worker followed a credential symlink")
	}
}

func assertStagedCredential(t *testing.T, directory string) {
	t.Helper()
	candidates, err := filepath.Glob(filepath.Join(directory, ".checkpoint-credential-*"))
	if err != nil || len(candidates) != 1 {
		t.Fatalf("expected exactly one staged credential: %v", err)
	}
	info, err := os.Stat(candidates[0])
	if err != nil || info.Mode() != 0o600 {
		t.Fatalf("staged credential was given worker file permissions before verification: %v", err)
	}
}

func TestCheckpointCredentialProcess(t *testing.T) {
	const (
		workerUID  = 65534
		fixtureDir = "/tmp/checkpoint-access-fixture"
	)
	base := filepath.Join(fixtureDir, "checkpoint-credential")
	path := CheckpointCredentialPath(base, 2)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	switch os.Getenv("CODENAME_CHECKPOINT_UID_FIXTURE") {
	case "create":
		check(os.Mkdir(fixtureDir, 0o755))
		check(PrepareCheckpointDirectory(base))
		check(ReplaceCheckpointCredential(path, workerUID, []byte("fixture"), func() error { return nil }))
		info, err := os.Stat(path)
		check(err)
		if info.Mode() != 0o400 || !validate.OwnerIs(info, int64(workerUID)) {
			t.Fatal("credential was created with unsafe permissions or owner")
		}
	case "read":
		raw, err := ReadCheckpointCredential(path, workerUID)
		check(err)
		if string(raw) != "fixture" {
			t.Fatal("worker did not read the current credential")
		}
	case "deny":
		if _, err := ReadCheckpointCredential(path, workerUID); err == nil {
			t.Fatal("another UID read the worker credential")
		}
	}
}
