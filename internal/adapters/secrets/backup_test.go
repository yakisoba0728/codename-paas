package secrets

import (
	"bytes"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestBackupCredentialOpensRetiredKey(t *testing.T) {
	fixture := testStore(t, "backup")
	scope := fixture.rows.intent.Plan.Scope
	scope.ProjectID, scope.EnvironmentID = work.ID{}, work.ID{}
	version := fixture.rows.promote.Version
	masterPublic, master, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Destroy()
	oldPublic, oldWrapped, err := GenerateStorageKey(masterPublic, version.Purpose)
	if err != nil {
		t.Fatal(err)
	}
	nextPublic, nextWrapped, err := GenerateStorageKey(masterPublic, version.Purpose)
	if err != nil {
		t.Fatal(err)
	}
	old := checked(NewPublicKeyring(map[ports.SecretPurpose]string{version.Purpose: oldPublic}))
	worker := checked(UnlockStorageManifest(master, []WrappedStorageKey{
		{Purpose: version.Purpose, KeyID: checked(StorageKeyID(oldPublic)), Wrapped: oldWrapped, State: StorageKeyRetired},
		{Purpose: version.Purpose, KeyID: checked(StorageKeyID(nextPublic)), Wrapped: nextWrapped, State: StorageKeyActive},
	}))
	value := []byte("fixture backup credential")
	payload := checked(encryptStorage(old, version.Purpose, versionContext(scope, version), value))
	var opened []byte
	err = worker.WithBackupCredential(scope, version, ports.StorageCiphertext(payload), func(raw []byte) error {
		if !bytes.Equal(raw, value) {
			t.Error("backup credential differs from the sealed value")
		}
		opened = raw
		return nil
	})
	if err != nil || len(opened) == 0 || len(bytes.Trim(opened, "\x00")) != 0 {
		t.Fatal("retired backup credential was not opened and cleared")
	}
}
