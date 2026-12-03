package paging

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestCursorPositionTimeWindowAndOrder(t *testing.T) {
	now := time.Unix(10_000, 0).UTC()
	binding := Binding{Key: work.Digest{1}, Domain: "fixture/", Action: "list"}
	for _, tc := range []struct {
		name          string
		asOf, created time.Time
		id            work.ID
		want          error
	}{
		{"at snapshot boundary", now, now, work.ID{2}, nil},
		{"last microsecond before expiry", now.Add(-15*time.Minute + time.Microsecond), now.Add(-20 * time.Minute), work.ID{2}, nil},
		{"at expiry", now.Add(-15 * time.Minute), now.Add(-20 * time.Minute), work.ID{2}, errcode.REQ001},
		{"future snapshot", now.Add(time.Microsecond), now, work.ID{2}, errcode.REQ001},
		{"row newer than snapshot", now.Add(-time.Second), now, work.ID{2}, errcode.REQ001},
		{"empty row ID", now, now, work.ID{}, errcode.REQ001},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := *binding.Encode(tc.asOf, tc.created, tc.id)
			asOf, before, id, err := binding.Decode(now, token)
			if !errors.Is(err, tc.want) {
				t.Fatalf("decode error = %v, want %v", err, tc.want)
			}
			if err == nil && (!asOf.Equal(tc.asOf) || !before.Equal(tc.created) || id != tc.id) {
				t.Fatalf("position = %v, %v, %v", asOf, before, id)
			}
			binding := binding
			binding.Action = "otherList"
			if _, _, _, err := binding.Decode(now, token); !errors.Is(err, errcode.REQ001) {
				t.Fatalf("other endpoint accepted cursor: %v", err)
			}
		})
	}
}
