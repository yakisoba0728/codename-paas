//go:build linux && integration

package e2e

import (
	"context"
	"crypto/rand"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/client"
)

// TestStackCleanupKeepsToItsRun starts containers the way stacks do and holds the stacks' cleanup to its contract. A
// stack sees its own containers only, and each must carry the runner's label, the one the runner's residue check lists;
// a removal that did not happen is a failure, while a container the engine no longer has counts as removed; one stack's
// cleanup leaves another stack's containers alone.
func TestStackCleanupKeepsToItsRun(t *testing.T) {
	if os.Getenv("CODENAME_TEST_POSTGRES") != "1" {
		t.Skip("CODENAME_TEST_POSTGRES=1: the containers run the pinned PostgreSQL image")
	}
	engine, err := client.New(client.FromEnv)
	require(t, err)
	t.Cleanup(func() { _ = engine.Close() })
	stack := func() *fullStack {
		prefix := "cn-e2e-" + strings.ToLower(rand.Text()[:10])
		return &fullStack{t: t, ctx: t.Context(), prefix: prefix, labels: resourceLabels(prefix), engine: engine, record: &stackRecord{}}
	}
	own, other := stack(), stack()
	start := func(s *fullStack, role string, labels map[string]string) {
		t.Helper()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := removeStackContainer(ctx, engine, s.container(role)); err != nil {
				t.Errorf("the test's own cleanup: %v", err)
			}
		})
		s.docker(append(append([]string{"run", "-d", "--name", s.container(role)}, labelOptions(labels)...),
			"--network", "none", "--user", fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()), "--cap-drop", "ALL",
			"--security-opt", "no-new-privileges", "--stop-signal", "KILL", "--tmpfs", "/var/lib/postgresql",
			"--entrypoint", "sleep", verifyPeerImage, "infinity")...)
	}
	mislabelled := maps.Clone(own.labels)
	mislabelled[gateLabel] = "cn-ci-another-run"
	start(own, "kept", own.labels)
	start(own, "mislabelled", mislabelled)
	start(other, "kept", other.labels)

	containers, networks, err := own.resources(t.Context())
	if err == nil || !strings.Contains(err.Error(), own.container("mislabelled")) {
		t.Errorf("a container of the stack without the runner's label: %v, want it reported", err)
	}
	if want := []string{own.container("kept"), own.container("mislabelled")}; !slices.Equal(containers, want) || len(networks) > 0 {
		t.Errorf("the stack's resources: containers %v and networks %v, want %v and none", containers, networks, want)
	}
	if gate := own.labels[gateLabel]; gate != "" {
		listed, err := engine.ContainerList(t.Context(), client.ContainerListOptions{All: true,
			Filters: make(client.Filters).Add("label", gateLabel+"="+gate)})
		require(t, err)
		var names []string
		for _, item := range listed.Items {
			for _, name := range item.Names {
				names = append(names, strings.TrimPrefix(name, "/"))
			}
		}
		if !slices.Contains(names, own.container("kept")) || !slices.Contains(names, other.container("kept")) {
			t.Errorf("the runner's residue filter %s=%s lists %v, want both stacks' containers", gateLabel, gate, names)
		}
	}
	require(t, removeStackContainer(t.Context(), engine, own.container("mislabelled")))

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := removeStackContainer(cancelled, engine, own.container("kept")); err == nil {
		t.Errorf("a removal that never reached the engine passed for a removal")
	}
	if !own.running("kept") {
		t.Fatalf("the container a failed removal left is not running")
	}
	require(t, removeStackContainer(t.Context(), engine, own.container("kept")))
	if err := removeStackContainer(t.Context(), engine, own.container("kept")); err != nil {
		t.Errorf("a container already removed: %v, want it counted as removed", err)
	}
	containers, networks, err = own.resources(t.Context())
	require(t, err)
	if len(containers)+len(networks) > 0 {
		t.Errorf("after its cleanup the stack still has containers %v and networks %v", containers, networks)
	}
	if !other.running("kept") {
		t.Errorf("another stack's container did not outlive this stack's cleanup")
	}
	if !t.Failed() {
		t.Log("정리 계약: 자기 스택 컨테이너만 보임, 실행 라벨 없는 자기 컨테이너 보고, 실패한 제거는 오류·이미 제거됨은 통과, 다른 스택 컨테이너 유지")
	}
}
