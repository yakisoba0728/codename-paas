package rest

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// An application whose targets keep failed candidates shows one
// RetainedInstances condition naming revision, ordinal and operation. Without
// one it shows none (02 A.7, wave3 residual ruling R-4).
func TestApplicationShowsRetainedCandidates(t *testing.T) {
	at := time.Date(2026, 12, 8, 4, 0, 0, 0, time.UTC)
	revision, operation := work.ID{1}, work.ID{2}
	row := ports.HierarchyRecord{Retained: []ports.RetainedInstance{
		{Revision: revision, Operation: operation, Ordinal: 3, HasOrdinal: true},
		{Revision: work.ID{4}},
	}, RetainedAt: at}
	got := retainedConditions(row)
	if len(got) != 1 || got[0].Type != "RetainedInstances" || got[0].Status != "True" || got[0].Reason != "FailedCandidateRetained" ||
		!got[0].LastTransitionTime.Equal(at) || got[0].Message == nil {
		t.Fatalf("retained condition = %+v", got)
	}
	want := "revision " + revision.String() + " ordinal 3 operation " + operation.String() +
		"; revision " + work.ID{4}.String() + " ordinal unknown operation " + work.ID{}.String()
	if *got[0].Message != want {
		t.Fatalf("message = %q, want %q", *got[0].Message, want)
	}
	if conditions := retainedConditions(ports.HierarchyRecord{}); conditions == nil || len(conditions) != 0 {
		t.Fatalf("an application without retained candidates must show no condition: %+v", conditions)
	}
	var many []ports.RetainedInstance
	for i := range 40 {
		many = append(many, ports.RetainedInstance{Revision: work.ID{byte(i)}, Ordinal: uint64(i), HasOrdinal: true})
	}
	long := retainedConditions(ports.HierarchyRecord{Retained: many, UpdatedAt: at})
	if message := *long[0].Message; utf8.RuneCountInString(message) > retainedConditionMessage || !strings.Contains(message, " 외 ") ||
		!long[0].LastTransitionTime.Equal(at) {
		t.Fatalf("long message = %d runes %q", utf8.RuneCountInString(message), message)
	}
}
