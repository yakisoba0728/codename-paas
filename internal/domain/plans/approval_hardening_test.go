package plans

import (
	"errors"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestApprovalIntentBindsCanonicalBatch(t *testing.T) {
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	items := []ApprovalItem{
		{ID: work.ID{2}, PlanID: model.PlanID{4}, Digest: work.Digest{6}},
		{ID: work.ID{1}, PlanID: model.PlanID{3}, Digest: work.Digest{5}},
	}
	intent, err := ApprovalIntent(scope, items, false)
	if err != nil || intent.Action != "approveApprovalBatch" || intent.Resource.Scope != scope || intent.Resource.Resource.ID != (work.ID{}) {
		t.Fatalf("batch approval intent = %+v, %v", intent, err)
	}
	if items[0].ID != (work.ID{2}) {
		t.Fatal("approval changed the order of caller input")
	}
	reversed := []ApprovalItem{items[1], items[0]}
	other, err := ApprovalIntent(scope, reversed, false)
	if err != nil || other.Digest != intent.Digest {
		t.Fatalf("reordering changed approval digest: %v", err)
	}
	reversed[0].Digest[0]++
	other, err = ApprovalIntent(scope, reversed, false)
	if err != nil || other.Digest == intent.Digest {
		t.Fatalf("plan digest change did not bind a distinct intent: %v", err)
	}
}

func TestApprovalIntentRejectsInvalidBatchMembersAndSize(t *testing.T) {
	scope := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}}
	items := make([]ApprovalItem, 11)
	for i := range items {
		items[i] = ApprovalItem{ID: work.ID{1, byte(i)}, PlanID: model.PlanID{2, byte(i)}, Digest: work.Digest{3, byte(i)}}
	}
	if _, err := ApprovalIntent(scope, items[:10], false); err != nil {
		t.Fatalf("maximum batch rejected: %v", err)
	}
	for _, tc := range []struct {
		name   string
		count  int
		deny   bool
		change func([]ApprovalItem)
	}{
		{name: "empty"},
		{name: "oversize", count: 11},
		{name: "denial batch", count: 2, deny: true},
		{name: "missing approval ID", count: 1, change: func(v []ApprovalItem) { v[0].ID = work.ID{} }},
		{name: "missing plan ID", count: 1, change: func(v []ApprovalItem) { v[0].PlanID = model.PlanID{} }},
		{name: "missing digest", count: 1, change: func(v []ApprovalItem) { v[0].Digest = work.Digest{} }},
		{name: "duplicate approval ID", count: 3, change: func(v []ApprovalItem) { v[2].ID = v[0].ID }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := slices.Clone(items[:tc.count])
			if tc.change != nil {
				tc.change(input)
			}
			if _, err := ApprovalIntent(scope, input, tc.deny); !errors.Is(err, errcode.REQ006) {
				t.Fatalf("approval intent error = %v, want %v", err, errcode.REQ006)
			}
		})
	}
}
