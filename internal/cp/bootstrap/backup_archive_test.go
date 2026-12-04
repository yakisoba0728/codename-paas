//go:build linux

package bootstrap

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestBackupArchiveCredentialBindsApprovedVersion(t *testing.T) {
	const encoded = `{"installation":"01000000-0000-0000-0000-000000000000","organization":"02000000-0000-0000-0000-000000000000",
	  "destination":"03000000-0000-0000-0000-000000000000","credential_version":"04000000-0000-0000-0000-000000000000",
	  "endpoint":"https://s3.example.test","bucket":"archive-bucket","prefix":"archives",
	  "region":"us-east-1","access_key_id":"archive-id","secret_key":"fixture-only"}`
	var root backupArchiveCredential
	if err := jsonv2.Unmarshal([]byte(encoded), &root, jsonv2.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	if root.Credential != (work.ID{4}) || root.AccessKeyID != "archive-id" {
		t.Fatal("root credential omitted the version or the scoped storage identity")
	}
	request := ports.BackupArchiveRequest{Operation: work.ID{5}}
	want, err := root.proof(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*backupArchiveCredential){
		func(key *backupArchiveCredential) { key.Credential[0]++ },
		func(key *backupArchiveCredential) { key.SecretKey = "another-key" },
		func(key *backupArchiveCredential) { key.Bucket = "another-bucket" },
	} {
		other := root
		change(&other)
		got, err := other.proof(request)
		if err != nil || got == want {
			t.Fatal("a different credential version or scope reused the proof")
		}
	}
	request.Operation[0]++
	got, err := root.proof(request)
	if err != nil || got == want {
		t.Fatal("a different operation reused the credential proof")
	}
}

func TestBackupVerificationClassifiesIntegritySeparatelyFromTransientFailure(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want errcode.Code
	}{
		{backup.ErrManifest, errcode.BACKUP001},
		{fmt.Errorf("wrapped: %w", backup.ErrIntegrity), errcode.BACKUP001},
		{errors.New("temporary storage failure"), errcode.WORK002},
		{&os.PathError{Op: "read", Path: "archive", Err: errors.New("fixture disk I/O failure")}, errcode.PLATFORM001},
		{errors.Join(backup.ErrObjectRead, &os.PathError{Op: "read", Path: "remote", Err: errors.New("fixture disk I/O failure")}), errcode.WORK002},
	} {
		if got := verificationFailure(tc.err); errcode.Of(got) != tc.want {
			t.Errorf("%v classified as %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestCheckpointKeyDirectoryErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		cause error
		want  errcode.Code
	}{
		{os.ErrNotExist, errcode.REQ006},
		{os.ErrPermission, errcode.REQ006},
		{syscall.ENOTDIR, errcode.REQ006},
		{errors.New("fixture disk I/O failure"), errcode.PLATFORM001},
	} {
		failure := &os.PathError{Op: "lstat", Path: checkpointKeysPath, Err: tc.cause}
		err := localKeyRestoreFailure(failure)
		var output bytes.Buffer
		entry, _ := errcode.Lookup(tc.want)
		if status := reportCheckpointError(&output, err); status != entry.CLIExit || output.String() != tc.want.Error()+"\n" {
			t.Errorf("%v returned %d, %q, want %v and exit %d", failure, status, output.String(), tc.want, entry.CLIExit)
		}
	}
}

func TestBackupProtectedPathRejectsNonDirectoryParent(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(parent, []byte("fixture"), 0o400); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "child")
	_, protectedErr := readSecretKeyFile(path, os.Geteuid(), 4096)
	_, apiErr := readPrivateAPISecret(path, 4096)
	for _, err := range []error{protectedErr, apiErr} {
		if got := errcode.Of(localKeyRestoreFailure(err)); got != errcode.REQ006 {
			t.Errorf("protected reader returned %v, classified as %v", err, got)
		}
	}
}

func TestBackupClassifiesLocalToolConfigurationIO(t *testing.T) {
	for _, test := range []struct {
		err  error
		want errcode.Code
	}{
		{execargv.ErrPolicy, errcode.REQ006},
		{errors.Join(execargv.ErrPolicy, execargv.ErrPolicyIO), errcode.PLATFORM001},
		{&os.PathError{Op: "lstat", Path: "passfile", Err: syscall.EIO}, errcode.PLATFORM001},
		{&os.PathError{Op: "lstat", Path: "passfile", Err: syscall.ENOTDIR}, errcode.REQ006},
	} {
		err := errors.Join(backup.ErrPostgresConfiguration, test.err)
		if got := errcode.Of(verificationFailure(err)); got != test.want {
			t.Errorf("verificationFailure(%v) = %v, want %v", err, got, test.want)
		}
	}
}

func TestCheckpointSeedRejectsSymbolicLinkAsInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint.seed")
	if err := os.Symlink("unused", path); err != nil {
		t.Fatal(err)
	}
	_, err := readCheckpointSignerSeed(path, os.Geteuid())
	if errors.Is(err, errSecretKeyIO) || errcode.Of(localKeyRestoreFailure(err)) != errcode.REQ006 {
		t.Fatalf("symbolic link returned %v, want invalid input", err)
	}
}
