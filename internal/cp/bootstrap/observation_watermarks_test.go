package bootstrap

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func TestHeartbeatObservationWatermarkValidation(t *testing.T) {
	resource, other := restartEvidenceID(1), restartEvidenceID(2)
	valid := &agentwire.ObservationWatermark{ResourceId: resource.String(), Sequence: 6}
	for _, test := range []struct {
		name  string
		marks []*agentwire.ObservationWatermark
		allow bool
	}{
		{"older agent", nil, true},
		{"current agent", []*agentwire.ObservationWatermark{valid}, true},
		{"duplicate resource", []*agentwire.ObservationWatermark{valid, valid}, false},
		{"reversed order", []*agentwire.ObservationWatermark{{ResourceId: other.String(), Sequence: 6}, valid}, false},
		{"malformed resource", []*agentwire.ObservationWatermark{{ResourceId: "bad", Sequence: 6}}, false},
		{"zero sequence", []*agentwire.ObservationWatermark{{ResourceId: resource.String()}}, false},
		{"observation at heartbeat sequence", []*agentwire.ObservationWatermark{{ResourceId: resource.String(), Sequence: 7}}, false},
		{"too many resources", make([]*agentwire.ObservationWatermark, agentwire.ObservationWatermarkLimit+1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			marks, err := heartbeatObservationWatermarks(&agentwire.Heartbeat{Sequence: 7, ObservationWatermarks: test.marks})
			if test.allow {
				if err != nil || len(marks) != len(test.marks) || len(marks) > 0 && (marks[0].Resource != resource || marks[0].Sequence != 6) {
					t.Fatalf("parsed watermarks = %v, %v", marks, err)
				}
			} else if !errors.Is(err, cpipc.ErrDenied) {
				t.Fatalf("invalid heartbeat: %v", err)
			}
		})
	}
}
