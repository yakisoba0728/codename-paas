//go:build integration

package kubernetes_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
)

// deleteFixtureByUID deletes one fixture object under a UID precondition.
// k3s's kine answers a delete that races the object's own removal with a
// precondition conflict naming an empty object UID, or with NotFound. The
// object is then read again: once the same UID is gone the delete has taken
// effect; while it remains the delete is retried briefly.
func deleteFixtureByUID(ctx context.Context, uid types.UID, remove func(context.Context) error,
	current func(context.Context) (types.UID, error)) error {
	return wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		return fixtureDeleted(uid, remove(ctx), func() (types.UID, error) { return current(ctx) })
	})
}

// fixtureDeleted decides one delete attempt. Any other error stops the test.
func fixtureDeleted(uid types.UID, deleteErr error, current func() (types.UID, error)) (bool, error) {
	if deleteErr == nil {
		return true, nil
	}
	if !deleteRaced(deleteErr) {
		return false, deleteErr
	}
	found, err := current()
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return found != uid, nil
}

func deleteRaced(err error) bool {
	return apierrors.IsNotFound(err) || (apierrors.IsConflict(err) && strings.Contains(err.Error(), "Precondition failed"))
}

func TestFixtureDeleteSettlesARacedRemoval(t *testing.T) {
	pods := schema.GroupResource{Resource: "pods"}
	const uid = types.UID("6f0c2f0e-0000-4000-8000-000000000001")
	raced := apierrors.NewConflict(pods, "fixture", errors.New(
		"StorageError: invalid object, Code: 4, Precondition failed: UID in precondition: "+string(uid)+", UID in object meta: "))
	missing := apierrors.NewNotFound(pods, "fixture")
	present := func() (types.UID, error) { return uid, nil }
	gone := func() (types.UID, error) { return "", missing }
	replaced := func() (types.UID, error) { return "6f0c2f0e-0000-4000-8000-000000000002", nil }
	unread := func() (types.UID, error) { return "", errors.New("read failed") }
	for _, tc := range []struct {
		name     string
		err      error
		current  func() (types.UID, error)
		done     bool
		wantFail bool
	}{
		{"deleted", nil, present, true, false},
		{"raced and gone", raced, gone, true, false},
		{"not found and gone", missing, gone, true, false},
		{"raced and replaced by another object", raced, replaced, true, false},
		{"raced while the same object remains", raced, present, false, false},
		{"raced and unreadable", raced, unread, false, true},
		{"other conflict", apierrors.NewConflict(pods, "fixture", errors.New("object was modified")), gone, false, true},
		{"forbidden", apierrors.NewForbidden(pods, "fixture", errors.New("denied")), gone, false, true},
	} {
		done, err := fixtureDeleted(uid, tc.err, tc.current)
		if done != tc.done || (err != nil) != tc.wantFail {
			t.Errorf("%s: done=%t err=%v, want done=%t fail=%t", tc.name, done, err, tc.done, tc.wantFail)
		}
	}
	attempts := 0
	err := deleteFixtureByUID(t.Context(), uid, func(context.Context) error {
		attempts++
		return raced
	}, func(context.Context) (types.UID, error) {
		if attempts < 3 {
			return uid, nil
		}
		return "", missing
	})
	if err != nil || attempts != 3 {
		t.Fatalf("raced delete retried %d times: %v", attempts, err)
	}
}
