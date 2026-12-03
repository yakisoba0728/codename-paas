//go:build integration

package docker_test

import (
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func testScaleAndRetire(t *testing.T, first, second node, digest work.Digest) {
	t.Helper()
	a, b := placement(first, 91, fixtureRepo, digest), placement(second, 91, fixtureRepo, digest)
	apply(t, first, a)
	// Standalone Docker scales a placement by assigning one slot to another host.
	apply(t, second, b)
	onlyReplica(t, first, a, true)
	onlyReplica(t, second, b, true)

	b.Resource.Generation++
	b.Resource.Fence++
	b.Docker.Operation = runtime.DockerRetire
	apply(t, second, b)
	if remaining := observe(t, second, b).Docker; len(remaining) != 0 {
		t.Fatalf("은퇴한 슬롯에 컨테이너가 남았습니다: %+v", remaining)
	}
	onlyReplica(t, first, a, true)
}
