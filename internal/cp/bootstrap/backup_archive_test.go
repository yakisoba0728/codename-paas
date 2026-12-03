//go:build linux

package bootstrap

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"testing"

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
		{fmt.Errorf("temporary storage failure"), errcode.WORK002},
	} {
		if got := verificationFailure(tc.err); !errors.Is(got, tc.want) {
			t.Errorf("%v classified as %v, want %v", tc.err, got, tc.want)
		}
	}
}
