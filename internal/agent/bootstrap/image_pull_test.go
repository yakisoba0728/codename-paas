package bootstrap

import (
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestImagePullCredentialIsBoundAndConsumedOnce(t *testing.T) {
	cache := &imagePullRuntime{secrets: make(map[pullCredentialKey]*pullCredential)}
	t.Cleanup(cache.clear)
	slot := pullCredentialKey{
		work:  work.WorkKey{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, OperationID: work.ID{3}, TargetID: work.ID{4}, Step: 11},
		agent: work.ID{5}, resource: work.ID{6}, generation: 2, image: work.Digest{7},
		scope: workcodec.BuildScope{Project: work.ID{8}, Environment: work.ID{9}, Trust: 3, Enrollment: 4},
	}
	version := work.ID{10}
	hold := func() {
		t.Helper()
		if err := cache.hold(slot, version, []byte("fixture-token")); err != nil {
			t.Fatal(err)
		}
	}
	if err := cache.hold(slot, version, []byte("fixture:\ninvalid")); err == nil {
		t.Fatal("a malformed credential reached the pull vault")
	}
	hold()
	if err := cache.hold(slot, version, []byte("fixture-token")); err == nil {
		t.Fatal("a replay refreshed a one-use credential")
	}
	for _, change := range []func(*pullCredentialKey){
		func(key *pullCredentialKey) { key.work.Step++ },
		func(key *pullCredentialKey) { key.work.TargetID = work.ID{12} },
		func(key *pullCredentialKey) { key.agent = work.ID{12} },
		func(key *pullCredentialKey) { key.generation++ },
		func(key *pullCredentialKey) { key.scope.Enrollment++ },
		func(key *pullCredentialKey) { key.image = work.Digest{12} },
	} {
		other := slot
		change(&other)
		if take := cache.take(other, version); take != nil {
			take.value.Destroy()
			t.Fatal("a different envelope consumed a scoped credential")
		}
	}
	if cache.take(slot, work.ID{12}) != nil {
		t.Fatal("a different registry credential version matched the slot")
	}
	entry := cache.take(slot, version)
	if entry == nil {
		t.Fatal("the bound request could not acquire a fresh credential")
	}
	entry.value.Destroy()
	if cache.take(slot, version) != nil {
		t.Fatal("the credential was available for a second pull")
	}
	hold()
	cache.clear()
	if cache.take(slot, version) != nil {
		t.Fatal("the next session could use a disconnected session's credential")
	}
	hold()
	cache.mu.Lock()
	cache.secrets[slot].expires = time.Now().Add(-time.Second)
	cache.mu.Unlock()
	if cache.take(slot, version) != nil {
		t.Fatal("expired material could be used before the cleanup timer ran")
	}
}
