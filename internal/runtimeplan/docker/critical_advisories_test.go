package docker_test

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/runtimeplan/docker"
	"github.com/codename-dev/codename/internal/testkit"
)

func TestCriticalAdvisoryDockerPlacement(t *testing.T) {
	planner, caps := docker.Planner{}, runtime.CapabilitySet{Runtime: work.RuntimeDocker}
	for _, tc := range testkit.DockerAdvisoryPlacements {
		t.Run(tc.Suite+"/"+tc.ID, func(t *testing.T) {
			in := placement()
			pin(&in)
			seen := runtime.Observation{Resource: in.Resource, Target: in.Target}
			if got, err := planner.Plan(in, seen); err != nil || len(got.Actions) != 1 || len(planner.Validate(in, caps)) != 0 {
				t.Fatalf("control placement rejected: %+v, %v", got, err)
			}
			tc.Change(&in, &seen)
			got, err := planner.Plan(in, seen)
			if !errors.Is(err, tc.Want) || len(got.Actions) != 0 {
				t.Fatalf("placement plan = %+v, %v; want %s and no actions", got, err, tc.Want)
			}
			if seen.Target == in.Target {
				if diagnostics := planner.Validate(in, caps); len(diagnostics) != 1 || diagnostics[0].Code != string(tc.Want) {
					t.Fatalf("placement diagnostics = %+v", diagnostics)
				}
			}
			t.Logf("placement rejected with %s; runtime actions 0", tc.Want)
		})
	}
}
